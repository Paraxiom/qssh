//! Port forwarding implementation for QSSH
//! Supports local (-L), remote (-R), and dynamic (-D) forwarding

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::{TcpListener, TcpStream};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, Mutex};
use crate::{Result, QsshError};
use crate::transport::{Transport, Message, ChannelMessage, ChannelType,
    GlobalRequestMessage, GlobalRequestType};

/// Port forwarding types
#[derive(Debug, Clone)]
pub enum ForwardType {
    /// Local port forwarding (-L)
    /// Listen locally, forward to remote
    Local {
        bind_addr: SocketAddr,
        remote_host: String,
        remote_port: u16,
    },
    /// Remote port forwarding (-R)
    /// Listen on remote, forward to local
    Remote {
        remote_bind_addr: SocketAddr,
        local_host: String,
        local_port: u16,
    },
    /// Dynamic port forwarding (-D)
    /// SOCKS proxy
    Dynamic {
        bind_addr: SocketAddr,
    },
}

/// Type alias for the remote-forward mapping table.
type ForwardMapping = HashMap<(String, u16), (String, u16)>;

/// Registry mapping (bind_host, bind_port) on the server to (local_host, local_port) on the client.
/// Used by the client to know where to connect when a ForwardedTcpip channel arrives.
#[derive(Debug, Clone)]
pub struct RemoteForwardRegistry {
    mappings: Arc<Mutex<ForwardMapping>>,
}

impl Default for RemoteForwardRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl RemoteForwardRegistry {
    pub fn new() -> Self {
        Self {
            mappings: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Register a remote forward mapping
    pub async fn insert(&self, bind_host: String, bind_port: u16, local_host: String, local_port: u16) {
        let mut map = self.mappings.lock().await;
        map.insert((bind_host, bind_port), (local_host, local_port));
    }

    /// Look up the local target for an incoming forwarded connection
    pub async fn lookup(&self, connected_host: &str, connected_port: u16) -> Option<(String, u16)> {
        let map = self.mappings.lock().await;
        map.get(&(connected_host.to_string(), connected_port)).cloned()
    }

    /// Remove a mapping
    pub async fn remove(&self, bind_host: &str, bind_port: u16) -> Option<(String, u16)> {
        let mut map = self.mappings.lock().await;
        map.remove(&(bind_host.to_string(), bind_port))
    }
}

/// Routes channel data from the client's message loop to active forwarded connections.
/// When a ForwardedTcpip channel is set up, a sender is registered here. The client's
/// message loop dispatches `ChannelMessage::Data` to the matching sender.
#[derive(Debug, Clone)]
pub struct ForwardedChannelRouter {
    senders: Arc<Mutex<HashMap<u32, mpsc::UnboundedSender<Vec<u8>>>>>,
}

impl Default for ForwardedChannelRouter {
    fn default() -> Self {
        Self::new()
    }
}

impl ForwardedChannelRouter {
    pub fn new() -> Self {
        Self {
            senders: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Register a sender for a channel
    pub async fn register(&self, channel_id: u32, sender: mpsc::UnboundedSender<Vec<u8>>) {
        let mut map = self.senders.lock().await;
        map.insert(channel_id, sender);
    }

    /// Route data to a channel's handler. Returns true if routed, false if no handler.
    ///
    /// This never waits: the handler's queue has no limit of its own. What
    /// bounds it is the channel's window (see `transport::flow`): the
    /// handler's channel is declared "by hand", and the other side cannot
    /// send more than the window until the handler has really taken what
    /// it was given. So a handler that stops reading stops its own sender
    /// and nobody else. (Until protocol 0.5 this waited for room in a
    /// queue of 256 messages, and one handler that stopped reading held up
    /// the connection's reader, hence every other channel.)
    pub async fn route_data(&self, channel_id: u32, data: Vec<u8>) -> bool {
        let map = self.senders.lock().await;
        match map.get(&channel_id) {
            Some(sender) => sender.send(data).is_ok(),
            None => false,
        }
    }

    /// Forget every channel: the connection is over. Each handler sees the
    /// end of its data and ends.
    pub async fn clear(&self) {
        self.senders.lock().await.clear();
    }

    /// Is no channel being carried at the moment?
    pub async fn is_empty(&self) -> bool {
        self.senders.lock().await.is_empty()
    }

    /// Check if a channel has a registered handler
    pub async fn has_channel(&self, channel_id: u32) -> bool {
        let map = self.senders.lock().await;
        map.contains_key(&channel_id)
    }

    /// Remove a channel's handler (called when the channel closes)
    pub async fn remove(&self, channel_id: u32) {
        let mut map = self.senders.lock().await;
        map.remove(&channel_id);
    }
}

/// Channel numbers for forwards opened by a client. They start far above
/// the numbers of its session channels (0, 1, 2, ...) and never repeat in
/// a process. Until 0.6.0 each forward drew a random number below 65536:
/// two forwards could draw the same one, or a session's.
static NEXT_CLIENT_FORWARD_CHANNEL: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0x4000_0000);

/// Channel numbers for channels opened by a server (a connection to a port
/// it listens on for a client): a range of their own, above the clients'.
static NEXT_SERVER_FORWARD_CHANNEL: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0x8000_0000);

/// The number for a forward channel a client opens.
pub fn next_client_forward_channel() -> u32 {
    let id = NEXT_CLIENT_FORWARD_CHANNEL.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    0x4000_0000 | (id & 0x3fff_ffff)
}

/// The number for a channel a server opens.
pub fn next_server_forward_channel() -> u32 {
    let id = NEXT_SERVER_FORWARD_CHANNEL.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    0x8000_0000 | (id & 0x7fff_ffff)
}

/// How long a side waits for the connection to a forward's target.
pub const FORWARD_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(20);

/// Carry one TCP connection over one channel, until both directions have
/// ended. Used by every forward, on both sides.
///
/// Each direction ends by itself, as with TCP:
/// - when the TCP side has nothing more to send, the other side is told
///   (`Eof`) and what still comes from it is still delivered;
/// - when the other side says it has nothing more to send (its `Eof`, seen
///   here as the end of `data_rx`), the TCP connection's sending half is
///   closed and what the TCP side still sends is still carried.
///
/// Until 0.6.0 the first direction to end closed the other: a program that
/// sends its request, closes its sending half and waits for the answer
/// never got the answer.
///
/// When both have ended the channel is closed (`Close`) and forgotten.
///
/// The channel must have been declared with `Flow::give_back_by_hand`
/// before its first data could arrive: the room is given back here, as the
/// data is written to the TCP connection. A TCP side that stops reading
/// therefore stops the other side's sender once the window is used, and
/// the rest of the connection goes on.
pub async fn bridge<S>(
    stream: S,
    transport: Transport,
    channel_id: u32,
    mut data_rx: mpsc::UnboundedReceiver<Vec<u8>>,
    router: ForwardedChannelRouter,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    // Any stream with two directions: a TCP connection, or the Unix socket
    // of a forwarded agent.
    let (mut tcp_read, mut tcp_write) = tokio::io::split(stream);
    // Set when the connection to the other side is lost: nothing more will
    // come from the router, so the direction that waits on it must end too.
    let (lost_tx, mut lost_rx) = tokio::sync::oneshot::channel::<()>();

    let transport_out = transport.clone();
    let to_channel = async move {
        let mut buffer = vec![0u8; 16 * 1024];
        loop {
            match tcp_read.read(&mut buffer).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let msg = Message::Channel(ChannelMessage::Data { channel_id, data: buffer[..n].to_vec() });
                    if transport_out.send_message(&msg).await.is_err() {
                        let _ = lost_tx.send(());
                        return;
                    }
                }
            }
        }
        if transport_out
            .send_message(&Message::Channel(ChannelMessage::Eof { channel_id }))
            .await
            .is_err()
        {
            let _ = lost_tx.send(());
        }
    };
    let transport_in = transport.clone();
    let to_tcp = async move {
        // Until the other direction has ended, it may report that the
        // connection was lost. Once it has ended without saying so, there
        // is nothing more to watch (and a finished watch must not be
        // polled again).
        let mut watching = true;
        loop {
            tokio::select! {
                received = data_rx.recv() => match received {
                    Some(data) if data.is_empty() => continue, // an accept signal
                    Some(data) => {
                        if tcp_write.write_all(&data).await.is_err() {
                            return; // the TCP side is gone
                        }
                        // Only now does the other side get this room back.
                        transport_in.data_taken(channel_id, data.len()).await;
                    }
                    None => break, // the other side has nothing more to send
                },
                lost = &mut lost_rx, if watching => {
                    if lost.is_ok() {
                        return;
                    }
                    watching = false;
                }
            }
        }
        let _ = tcp_write.shutdown().await;
    };
    tokio::join!(to_channel, to_tcp);

    router.remove(channel_id).await;
    let _ = transport.send_message(&Message::Channel(ChannelMessage::Close { channel_id })).await;
    log::debug!("forward channel {} ended", channel_id);
}

/// Read `[bind_address:]port` at the start of a forward's description.
/// `localhost` is 127.0.0.1 and `*` every address.
fn parse_bind(bind: Option<&str>, port: &str, default: [u8; 4]) -> Result<SocketAddr> {
    let port: u16 = port
        .parse()
        .map_err(|_| QsshError::Config(format!("Invalid port: {port}")))?;
    let ip: std::net::IpAddr = match bind {
        None => default.into(),
        Some("localhost") => [127, 0, 0, 1].into(),
        Some("*") => [0, 0, 0, 0].into(),
        Some(text) => text
            .parse()
            .map_err(|_| QsshError::Config(format!("Invalid bind address: {text}")))?,
    };
    Ok(SocketAddr::new(ip, port))
}

/// Port forwarding manager
pub struct PortForwardManager {
    transport: Arc<Transport>,
    forwards: Vec<ForwardType>,
    remote_registry: RemoteForwardRegistry,
    channel_router: ForwardedChannelRouter,
}

impl PortForwardManager {
    pub fn new(transport: Arc<Transport>) -> Self {
        Self {
            transport,
            forwards: Vec::new(),
            remote_registry: RemoteForwardRegistry::new(),
            channel_router: ForwardedChannelRouter::new(),
        }
    }

    /// Get a clone of the remote forward registry (for sharing with the client message handler)
    pub fn remote_registry(&self) -> RemoteForwardRegistry {
        self.remote_registry.clone()
    }

    /// Get a clone of the forwarded channel router (for sharing with the client message handler)
    pub fn channel_router(&self) -> ForwardedChannelRouter {
        self.channel_router.clone()
    }
    
    /// Parse forwarding spec (e.g., "8080:localhost:80")
    pub fn parse_forward_spec(spec: &str, forward_type: &str) -> Result<ForwardType> {
        let parts: Vec<&str> = spec.split(':').collect();
        // `port:host:hostport`, or `bind_address:port:host:hostport`.
        let (bind, rest) = match parts.len() {
            4 => (Some(parts[0]), &parts[1..]),
            _ => (None, &parts[..]),
        };

        match forward_type {
            "local" => {
                if rest.len() != 3 {
                    return Err(QsshError::Config("Invalid local forward spec. Use: [bind_address:]local_port:remote_host:remote_port".into()));
                }
                let remote_port: u16 = rest[2].parse()
                    .map_err(|_| QsshError::Config("Invalid remote port".into()))?;
                Ok(ForwardType::Local {
                    bind_addr: parse_bind(bind, rest[0], [127, 0, 0, 1])?,
                    remote_host: rest[1].to_string(),
                    remote_port,
                })
            }
            "remote" => {
                if rest.len() != 3 {
                    return Err(QsshError::Config("Invalid remote forward spec. Use: [bind_address:]remote_port:local_host:local_port".into()));
                }
                let local_port: u16 = rest[2].parse()
                    .map_err(|_| QsshError::Config("Invalid local port".into()))?;
                // The server listens on its own machine only, unless asked
                // otherwise. Until 0.6.0 the default was every address,
                // which offers the client's service to the server's whole
                // network.
                Ok(ForwardType::Remote {
                    remote_bind_addr: parse_bind(bind, rest[0], [127, 0, 0, 1])?,
                    local_host: rest[1].to_string(),
                    local_port,
                })
            }
            "dynamic" => {
                let port: u16 = spec.parse()
                    .map_err(|_| QsshError::Config("Invalid SOCKS port".into()))?;
                
                Ok(ForwardType::Dynamic {
                    bind_addr: ([127, 0, 0, 1], port).into(),
                })
            }
            _ => Err(QsshError::Config("Unknown forward type".into()))
        }
    }
    
    /// Start local port forwarding
    pub async fn start_local_forward(
        &self,
        bind_addr: SocketAddr,
        remote_host: String,
        remote_port: u16,
    ) -> Result<()> {
        let listener = TcpListener::bind(bind_addr).await?;
        let transport = self.transport.clone();
        let channel_router = self.channel_router.clone();

        log::info!("Local port forwarding: {} -> {}:{}", bind_addr, remote_host, remote_port);

        tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((stream, peer_addr)) => {
                        log::debug!("Accepted connection from {} for forwarding", peer_addr);

                        let transport = transport.clone();
                        let remote_host = remote_host.clone();
                        let channel_router = channel_router.clone();

                        tokio::spawn(async move {
                            if let Err(e) = handle_local_forward(
                                stream,
                                transport,
                                remote_host,
                                remote_port,
                                channel_router,
                            ).await {
                                log::error!("Forward error: {}", e);
                            }
                        });
                    }
                    Err(e) => {
                        log::error!("Accept error: {}", e);
                    }
                }
            }
        });

        Ok(())
    }
    
    /// Start all configured forwards
    pub async fn start_all(&mut self) -> Result<()> {
        for forward in self.forwards.clone() {
            match forward {
                ForwardType::Local { bind_addr, remote_host, remote_port } => {
                    self.start_local_forward(bind_addr, remote_host, remote_port).await?;
                }
                ForwardType::Remote { remote_bind_addr, local_host, local_port } => {
                    self.start_remote_forward(remote_bind_addr, local_host, local_port).await?;
                }
                ForwardType::Dynamic { bind_addr } => {
                    self.start_socks_proxy(bind_addr).await?;
                }
            }
        }
        Ok(())
    }

    /// Start remote port forwarding (-R)
    ///
    /// Sends a GlobalRequest(TcpipForward) to the server asking it to listen on
    /// `remote_bind_addr`. When the server accepts connections on that port, it
    /// opens ForwardedTcpip channels back to us; the client-side handler connects
    /// those to `local_host:local_port`.
    pub async fn start_remote_forward(
        &self,
        remote_bind_addr: SocketAddr,
        local_host: String,
        local_port: u16,
    ) -> Result<()> {
        let bind_host = remote_bind_addr.ip().to_string();
        let bind_port = remote_bind_addr.port();

        log::info!("Requesting remote forward: {}:{} (server) -> {}:{} (local)",
            bind_host, bind_port, local_host, local_port);

        // Send TcpipForward global request
        let request = Message::GlobalRequest(GlobalRequestMessage {
            request_type: GlobalRequestType::TcpipForward {
                bind_host: bind_host.clone(),
                bind_port,
            },
            want_reply: true,
        });
        self.transport.send_message(&request).await?;

        // Wait for success or failure
        let reply = self.transport.receive_message::<Message>().await?;
        match reply {
            Message::GlobalRequestSuccess(success) => {
                let actual_port = success.bound_port;
                log::info!("Remote forward established: server listening on {}:{}",
                    bind_host, actual_port);

                // Register mapping so handle_forwarded_channel knows where to connect
                self.remote_registry.insert(
                    bind_host, actual_port, local_host, local_port,
                ).await;

                Ok(())
            }
            Message::GlobalRequestFailure => {
                Err(QsshError::Protocol(format!(
                    "Server refused remote forward on {}:{}", bind_host, bind_port
                )))
            }
            other => {
                Err(QsshError::Protocol(format!(
                    "Unexpected reply to TcpipForward request: {:?}", other
                )))
            }
        }
    }
    
    /// Start SOCKS proxy for dynamic forwarding
    pub async fn start_socks_proxy(&self, bind_addr: SocketAddr) -> Result<()> {
        let listener = TcpListener::bind(bind_addr).await?;
        let transport = self.transport.clone();
        let channel_router = self.channel_router.clone();

        log::info!("SOCKS proxy listening on {}", bind_addr);

        tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((stream, peer_addr)) => {
                        log::debug!("SOCKS connection from {}", peer_addr);

                        let transport = transport.clone();
                        let channel_router = channel_router.clone();
                        tokio::spawn(async move {
                            if let Err(e) = handle_socks_connection(stream, transport, channel_router).await {
                                log::error!("SOCKS error: {}", e);
                            }
                        });
                    }
                    Err(e) => {
                        log::error!("SOCKS accept error: {}", e);
                    }
                }
            }
        });

        Ok(())
    }
    
    /// Add a forward configuration
    pub fn add_forward(&mut self, forward: ForwardType) {
        self.forwards.push(forward);
    }
}

/// Handle a local forward connection
async fn handle_local_forward(
    local_stream: TcpStream,
    transport: Arc<Transport>,
    remote_host: String,
    remote_port: u16,
    channel_router: ForwardedChannelRouter,
) -> Result<()> {
    let channel_id = next_client_forward_channel();

    // Register with channel router to receive server responses
    // Room on this channel is given back as the bridge writes the data to
    // the TCP connection, and not before: that is what bounds the queue.
    let (data_tx, mut data_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    transport.flow().give_back_by_hand(channel_id);
    channel_router.register(channel_id, data_tx).await;

    // Open DirectTcpip channel — includes target in the channel type
    let open_msg = Message::Channel(ChannelMessage::Open {
        channel_id,
        channel_type: ChannelType::DirectTcpip {
            host: remote_host.clone(),
            port: remote_port,
            originator_host: "127.0.0.1".to_string(),
            originator_port: local_stream.local_addr()
                .map(|a| a.port()).unwrap_or(0),
        },
        window_size: 1024 * 1024,
        max_packet_size: 32768,
    });
    if let Err(e) = transport.send_message(&open_msg).await {
        channel_router.remove(channel_id).await;
        return Err(e);
    }

    // The server answers when it has reached the target, or failed to:
    // an accept (an empty message through the router), or the channel's
    // close (the router forgets it, and the queue ends).
    let wait = FORWARD_CONNECT_TIMEOUT + std::time::Duration::from_secs(10);
    match tokio::time::timeout(wait, data_rx.recv()).await {
        Ok(Some(data)) if data.is_empty() => {
            log::debug!("Local forward channel {} accepted", channel_id);
        }
        Ok(Some(_)) => {
            channel_router.remove(channel_id).await;
            return Err(QsshError::Protocol("Data on a forward before its accept".into()));
        }
        Ok(None) => {
            return Err(QsshError::Connection(format!(
                "The server could not reach {}:{} (or may not forward)", remote_host, remote_port
            )));
        }
        Err(_) => {
            channel_router.remove(channel_id).await;
            let _ = transport.send_message(&Message::Channel(ChannelMessage::Close { channel_id })).await;
            return Err(QsshError::Protocol("Timeout waiting for channel accept".into()));
        }
    }

    bridge(local_stream, (*transport).clone(), channel_id, data_rx, channel_router).await;
    Ok(())
}

/// Handle an incoming ForwardedTcpip channel from the server (remote forward, client side).
///
/// The server opened a channel because someone connected to the remotely-forwarded port.
/// We look up the registry to find the local target, connect to it, accept the channel,
/// register the channel in the router so the message loop can feed data, and bridge
/// data bidirectionally.
pub async fn handle_forwarded_channel(
    channel_id: u32,
    connected_host: String,
    connected_port: u16,
    transport: Arc<Transport>,
    registry: RemoteForwardRegistry,
    router: ForwardedChannelRouter,
) -> Result<()> {
    // Whatever goes wrong before the channel is carried, the server is told
    // (`Close`): it must not wait for an accept that will not come.
    let refuse = |transport: Arc<Transport>| async move {
        let _ = transport.send_message(&Message::Channel(ChannelMessage::Close { channel_id })).await;
    };

    // Look up local target
    let Some((local_host, local_port)) = registry.lookup(&connected_host, connected_port).await else {
        refuse(transport.clone()).await;
        return Err(QsshError::Protocol(format!(
            "No remote forward registered for {}:{}", connected_host, connected_port
        )));
    };

    log::info!("Forwarded channel {} for {}:{} -> connecting to {}:{}",
        channel_id, connected_host, connected_port, local_host, local_port);

    // Connect to local target
    let local_addr = format!("{}:{}", local_host, local_port);
    let local_stream = match tokio::time::timeout(FORWARD_CONNECT_TIMEOUT, TcpStream::connect(&local_addr)).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(e)) => {
            refuse(transport.clone()).await;
            return Err(QsshError::Connection(format!("Failed to connect to local target {}: {}", local_addr, e)));
        }
        Err(_) => {
            refuse(transport.clone()).await;
            return Err(QsshError::Connection(format!("No answer from local target {}", local_addr)));
        }
    };

    // Registered before the accept is sent: what the server sends right
    // after the accept must find its way. (Until 0.6.0 it was registered
    // after, and the first data could be lost.)
    let (tx, rx) = mpsc::unbounded_channel::<Vec<u8>>();
    transport.flow().give_back_by_hand(channel_id);
    router.register(channel_id, tx).await;

    let accept = Message::Channel(ChannelMessage::Accept {
        channel_id,
        sender_channel: channel_id,
        window_size: 1024 * 1024,
        max_packet_size: 32768,
    });
    if let Err(e) = transport.send_message(&accept).await {
        router.remove(channel_id).await;
        return Err(e);
    }

    bridge(local_stream, (*transport).clone(), channel_id, rx, router).await;
    Ok(())
}

/// Handle SOCKS5 connection
async fn handle_socks_connection(
    mut stream: TcpStream,
    transport: Arc<Transport>,
    channel_router: ForwardedChannelRouter,
) -> Result<()> {
    // SOCKS5 handshake
    let mut buffer = vec![0u8; 1024];
    
    // Read version and methods
    let n = stream.read(&mut buffer).await?;
    if n < 3 || buffer[0] != 0x05 {
        return Err(QsshError::Protocol("Invalid SOCKS5 handshake".into()));
    }
    
    // Send no auth required
    stream.write_all(&[0x05, 0x00]).await?;
    
    // Read connect request
    let n = stream.read(&mut buffer).await?;
    if n < 10 || buffer[0] != 0x05 || buffer[1] != 0x01 {
        return Err(QsshError::Protocol("Invalid SOCKS5 connect request".into()));
    }
    
    // Parse destination
    let addr_type = buffer[3];
    let (dest_host, dest_port) = match addr_type {
        0x01 => {
            // IPv4
            let addr = format!("{}.{}.{}.{}", buffer[4], buffer[5], buffer[6], buffer[7]);
            let port = u16::from_be_bytes([buffer[8], buffer[9]]);
            (addr, port)
        }
        0x03 => {
            // Domain name
            let len = buffer[4] as usize;
            let domain = String::from_utf8_lossy(&buffer[5..5+len]).to_string();
            let port = u16::from_be_bytes([buffer[5+len], buffer[6+len]]);
            (domain, port)
        }
        _ => return Err(QsshError::Protocol("Unsupported SOCKS5 address type".into())),
    };
    
    // Send success response
    stream.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await?;
    
    // Forward the connection
    handle_local_forward(stream, transport, dest_host, dest_port, channel_router).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_local_forward() {
        let forward = PortForwardManager::parse_forward_spec("8080:localhost:80", "local").unwrap();

        match forward {
            ForwardType::Local { bind_addr, remote_host, remote_port } => {
                assert_eq!(bind_addr.port(), 8080);
                assert_eq!(remote_host, "localhost");
                assert_eq!(remote_port, 80);
            }
            _ => panic!("Wrong forward type"),
        }
    }

    /// A listener asked of the server is on the server's own machine only,
    /// unless the description names another address.
    #[test]
    fn a_forward_listens_on_its_own_machine_unless_told_otherwise() {
        let bind = |spec: &str, kind: &str| match PortForwardManager::parse_forward_spec(spec, kind).unwrap() {
            ForwardType::Remote { remote_bind_addr, .. } => remote_bind_addr.to_string(),
            ForwardType::Local { bind_addr, .. } => bind_addr.to_string(),
            ForwardType::Dynamic { bind_addr } => bind_addr.to_string(),
        };
        assert_eq!(bind("9090:localhost:8080", "remote"), "127.0.0.1:9090");
        assert_eq!(bind("0.0.0.0:9090:localhost:8080", "remote"), "0.0.0.0:9090");
        assert_eq!(bind("*:9090:localhost:8080", "remote"), "0.0.0.0:9090");
        assert_eq!(bind("192.168.1.44:9090:localhost:8080", "remote"), "192.168.1.44:9090");
        assert_eq!(bind("8080:localhost:80", "local"), "127.0.0.1:8080");
        assert_eq!(bind("localhost:8080:example.org:80", "local"), "127.0.0.1:8080");
        assert_eq!(bind("0.0.0.0:8080:example.org:80", "local"), "0.0.0.0:8080");
        assert!(PortForwardManager::parse_forward_spec("nonsense:9090:localhost:8080", "remote").is_err());
        assert!(PortForwardManager::parse_forward_spec("1:2:3:4:5", "local").is_err());
    }

    #[test]
    fn forward_channels_have_numbers_of_their_own() {
        let (a, b) = (next_client_forward_channel(), next_client_forward_channel());
        let (c, d) = (next_server_forward_channel(), next_server_forward_channel());
        assert!(a != b && c != d);
        assert!((0x4000_0000..0x8000_0000).contains(&a) && (0x4000_0000..0x8000_0000).contains(&b));
        assert!(c >= 0x8000_0000 && d >= 0x8000_0000);
    }

    #[test]
    fn test_parse_remote_forward() {
        let forward = PortForwardManager::parse_forward_spec("9090:localhost:8080", "remote").unwrap();

        match forward {
            ForwardType::Remote { remote_bind_addr, local_host, local_port } => {
                assert_eq!(remote_bind_addr.port(), 9090);
                assert_eq!(remote_bind_addr.ip().to_string(), "127.0.0.1");
                assert_eq!(local_host, "localhost");
                assert_eq!(local_port, 8080);
            }
            _ => panic!("Wrong forward type"),
        }
    }

    #[test]
    fn test_parse_remote_forward_different_ports() {
        let forward = PortForwardManager::parse_forward_spec("443:127.0.0.1:3000", "remote").unwrap();

        match forward {
            ForwardType::Remote { remote_bind_addr, local_host, local_port } => {
                assert_eq!(remote_bind_addr.port(), 443);
                assert_eq!(local_host, "127.0.0.1");
                assert_eq!(local_port, 3000);
            }
            _ => panic!("Wrong forward type"),
        }
    }

    #[test]
    fn test_parse_remote_forward_invalid() {
        // Missing local port
        assert!(PortForwardManager::parse_forward_spec("9090:localhost", "remote").is_err());
        // Not a number
        assert!(PortForwardManager::parse_forward_spec("abc:localhost:8080", "remote").is_err());
    }

    #[test]
    fn test_parse_dynamic_forward() {
        let forward = PortForwardManager::parse_forward_spec("1080", "dynamic").unwrap();

        match forward {
            ForwardType::Dynamic { bind_addr } => {
                assert_eq!(bind_addr.port(), 1080);
            }
            _ => panic!("Wrong forward type"),
        }
    }

    #[tokio::test]
    async fn test_remote_forward_registry_insert_lookup() {
        let registry = RemoteForwardRegistry::new();

        // Insert a mapping
        registry.insert("0.0.0.0".into(), 9090, "localhost".into(), 8080).await;

        // Lookup should succeed
        let result = registry.lookup("0.0.0.0", 9090).await;
        assert_eq!(result, Some(("localhost".to_string(), 8080)));

        // Lookup for non-existent should return None
        let result = registry.lookup("0.0.0.0", 9999).await;
        assert_eq!(result, None);
    }

    #[tokio::test]
    async fn test_remote_forward_registry_remove() {
        let registry = RemoteForwardRegistry::new();

        registry.insert("0.0.0.0".into(), 9090, "localhost".into(), 8080).await;

        // Remove should return the mapping
        let removed = registry.remove("0.0.0.0", 9090).await;
        assert_eq!(removed, Some(("localhost".to_string(), 8080)));

        // Lookup should now fail
        assert_eq!(registry.lookup("0.0.0.0", 9090).await, None);

        // Remove again should return None
        assert_eq!(registry.remove("0.0.0.0", 9090).await, None);
    }

    #[tokio::test]
    async fn test_remote_forward_registry_multiple_entries() {
        let registry = RemoteForwardRegistry::new();

        registry.insert("0.0.0.0".into(), 9090, "localhost".into(), 8080).await;
        registry.insert("0.0.0.0".into(), 9091, "localhost".into(), 3000).await;
        registry.insert("127.0.0.1".into(), 443, "10.0.0.1".into(), 443).await;

        assert_eq!(registry.lookup("0.0.0.0", 9090).await, Some(("localhost".to_string(), 8080)));
        assert_eq!(registry.lookup("0.0.0.0", 9091).await, Some(("localhost".to_string(), 3000)));
        assert_eq!(registry.lookup("127.0.0.1", 443).await, Some(("10.0.0.1".to_string(), 443)));
    }

    #[tokio::test]
    async fn test_forwarded_channel_router() {
        let router = ForwardedChannelRouter::new();

        // No channel registered
        assert!(!router.has_channel(1).await);
        assert!(!router.route_data(1, vec![1, 2, 3]).await);

        // Register a channel
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        router.register(1, tx).await;

        assert!(router.has_channel(1).await);

        // Route data
        assert!(router.route_data(1, vec![42, 43]).await);
        let received = rx.recv().await.unwrap();
        assert_eq!(received, vec![42, 43]);

        // Remove channel
        router.remove(1).await;
        assert!(!router.has_channel(1).await);
    }

    #[tokio::test]
    async fn test_forwarded_channel_router_multiple_channels() {
        let router = ForwardedChannelRouter::new();

        let (tx1, mut rx1) = tokio::sync::mpsc::unbounded_channel();
        let (tx2, mut rx2) = tokio::sync::mpsc::unbounded_channel();

        router.register(100, tx1).await;
        router.register(200, tx2).await;

        // Route to channel 100
        assert!(router.route_data(100, vec![1]).await);
        assert_eq!(rx1.recv().await.unwrap(), vec![1]);

        // Route to channel 200
        assert!(router.route_data(200, vec![2]).await);
        assert_eq!(rx2.recv().await.unwrap(), vec![2]);

        // Channel 300 doesn't exist
        assert!(!router.route_data(300, vec![3]).await);
    }

    #[tokio::test]
    async fn test_router_accept_signal() {
        // Empty vec is used as the "channel accepted" signal
        let router = ForwardedChannelRouter::new();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        router.register(42, tx).await;

        // Send accept signal (empty vec)
        assert!(router.route_data(42, Vec::new()).await);
        let signal = rx.recv().await.unwrap();
        assert!(signal.is_empty(), "Accept signal should be empty vec");

        // Then send actual data
        assert!(router.route_data(42, vec![0xDE, 0xAD]).await);
        let data = rx.recv().await.unwrap();
        assert_eq!(data, vec![0xDE, 0xAD]);
    }

    #[tokio::test]
    async fn test_router_remove_drops_sender() {
        let router = ForwardedChannelRouter::new();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        router.register(99, tx).await;

        router.remove(99).await;

        // After remove, routing should fail
        assert!(!router.route_data(99, vec![1]).await);
        // Receiver should get None (sender dropped)
        assert!(rx.recv().await.is_none());
    }
}