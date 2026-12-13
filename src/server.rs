//! QSSH server implementation

use crate::{
    Result, QsshError,
    audit::AuditLogger,
    crypto::PqKeyExchange,
    transport::{Transport, Message, ChannelMessage, ChannelType,
        GlobalRequestMessage, GlobalRequestType, GlobalRequestSuccessMessage},
    handshake::ServerHandshake,
    restrictions::Restrictions,
    shell_handler_thread::ShellSessionThread,
    port_forward::ForwardedChannelRouter,
};
use tokio::net::{TcpListener, TcpStream};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::{Mutex, mpsc};

/// QSSH server configuration
#[derive(Clone)]
pub struct QsshServerConfig {
    pub listen_addr: String,
    /// The server's identity: every handshake is signed with it and clients
    /// pin its Falcon-512 public key. `new()` generates a throwaway one;
    /// a real server replaces it with its persistent key (qsshd loads
    /// `--host-key`).
    pub host_key: Arc<PqKeyExchange>,
    pub max_connections: usize,
    pub authorized_keys: HashMap<String, Vec<u8>>, // username -> public key
    pub qkd_enabled: bool,
    pub qkd_endpoint: Option<String>,
    pub quantum_native: bool,
    /// Path to QKD client certificate
    pub qkd_cert_path: Option<String>,
    /// Path to QKD client private key
    pub qkd_key_path: Option<String>,
    /// Path to QKD CA certificate
    pub qkd_ca_path: Option<String>,
    /// Structured audit logger (hash-chained JSONL)
    pub audit: AuditLogger,
    /// CA keys trusted to sign user certificates. Empty (the default):
    /// certificate login is refused.
    pub trusted_user_ca_keys: Vec<crate::certificate::PublicKey>,
    /// May an account log in with a password (one that `qssh-passwd` gave
    /// it; the system's passwords are never read)? Allowed by default, as
    /// with OpenSSH.
    pub password_authentication: bool,
    /// Who may reach a listener a client asks of this server (`-R`).
    pub gateway_ports: GatewayPorts,
    /// How long a connection has to log in, from its first byte to the end
    /// of its handshake; after that it is closed (as OpenSSH's
    /// `LoginGraceTime`). Until 0.8.0 there was no limit: a connection that
    /// sent nothing was kept for ever.
    pub login_grace_time: std::time::Duration,
    /// How many connections may be logging in at the same time (as the
    /// last number of OpenSSH's `MaxStartups`); one more is closed at
    /// once. `max_connections` counts only the connections that have
    /// logged in.
    pub max_startups: usize,
    /// How many of those may come from one address (one IPv4 address, or
    /// one /64 of IPv6 addresses), as OpenSSH's `PerSourceMaxStartups`.
    /// Without it one machine that opens `max_startups` connections and
    /// says nothing keeps everybody else from logging in.
    pub max_startups_per_source: usize,
}

/// Who may reach a listener a client asks of the server, as OpenSSH's
/// `GatewayPorts`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum GatewayPorts {
    /// Only the server's own machine, whatever the client asks (the default).
    #[default]
    No,
    /// Every machine that reaches the server, whatever the client asks.
    Yes,
    /// What the client asks: its own machine unless it names another address.
    ClientSpecified,
}

impl std::str::FromStr for GatewayPorts {
    type Err = String;
    fn from_str(s: &str) -> std::result::Result<Self, String> {
        match s.to_ascii_lowercase().as_str() {
            "no" => Ok(Self::No),
            "yes" => Ok(Self::Yes),
            "clientspecified" => Ok(Self::ClientSpecified),
            other => Err(format!("{other:?}: expected no, yes or clientspecified")),
        }
    }
}

impl QsshServerConfig {
    pub fn new(listen_addr: &str) -> Result<Self> {
        let host_key = PqKeyExchange::new()?;
        let audit_path = std::env::var("QSSH_AUDIT_LOG")
            .unwrap_or_else(|_| "/var/log/qssh/audit.jsonl".to_string());

        Ok(Self {
            listen_addr: listen_addr.to_string(),
            host_key: Arc::new(host_key),
            max_connections: 100,
            authorized_keys: HashMap::new(),
            qkd_enabled: false,
            qkd_endpoint: None,
            quantum_native: true,  // Default to quantum-native
            qkd_cert_path: None,
            qkd_key_path: None,
            qkd_ca_path: None,
            audit: AuditLogger::new(std::path::PathBuf::from(audit_path)),
            trusted_user_ca_keys: Vec::new(),
            password_authentication: true,
            gateway_ports: GatewayPorts::No,
            login_grace_time: std::time::Duration::from_secs(120),
            max_startups: 100,
            max_startups_per_source: 10,
        })
    }

    pub fn add_authorized_key(&mut self, username: &str, public_key: Vec<u8>) {
        self.authorized_keys.insert(username.to_string(), public_key);
    }
}

/// QSSH server
pub struct QsshServer {
    config: QsshServerConfig,
    connections: Arc<Mutex<HashMap<String, ClientConnection>>>,
}

impl QsshServer {
    /// Create new QSSH server
    pub fn new(config: QsshServerConfig) -> Self {
        Self {
            config,
            connections: Arc::new(Mutex::new(HashMap::new())),
        }
    }
    
    /// Start the server
    pub async fn start(&self) -> Result<()> {
        let listener = TcpListener::bind(&self.config.listen_addr).await
            .map_err(|e| QsshError::Connection(format!("Failed to bind: {}", e)))?;
        
        log::info!("QSSH server listening on {}", self.config.listen_addr);

        // One permit per connection that has not logged in yet.
        // (A semaphore has a largest size, and panics above it.)
        let startups = Arc::new(tokio::sync::Semaphore::new(
            self.config.max_startups.min(tokio::sync::Semaphore::MAX_PERMITS),
        ));
        // And how many of them each address has.
        let per_source: Arc<std::sync::Mutex<HashMap<std::net::IpAddr, usize>>> =
            Arc::new(std::sync::Mutex::new(HashMap::new()));

        loop {
            // An error here is about one connection, or about what this
            // process has left (descriptors, memory): never a reason to
            // stop serving the sessions that are open. Until 0.8.0 any
            // error ended the daemon, and running out of descriptors is
            // something a client that has not logged in could cause.
            let (stream, addr) = match listener.accept().await {
                Ok(accepted) => accepted,
                Err(e) => {
                    log::error!("Accept failed: {}", e);
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    continue;
                }
            };

            log::info!("New connection from {}", addr);

            // Check connection limit
            {
                let connections = self.connections.lock().await;
                if connections.len() >= self.config.max_connections {
                    log::warn!("Connection limit reached, rejecting {}", addr);
                    continue;
                }
            }
            let source = startup_source(addr.ip());
            let startup = {
                let mut counts = per_source.lock().unwrap_or_else(|e| e.into_inner());
                let of_this_source = counts.get(&source).copied().unwrap_or(0);
                if of_this_source >= self.config.max_startups_per_source {
                    log::warn!(
                        "{} connections from {} are logging in already, rejecting {}",
                        of_this_source, source, addr
                    );
                    continue;
                }
                match startups.clone().try_acquire_owned() {
                    Ok(place) => {
                        counts.insert(source, of_this_source + 1);
                        Startup { _place: place, source, per_source: per_source.clone() }
                    }
                    Err(_) => {
                        log::warn!(
                            "{} connections are logging in already, rejecting {}",
                            self.config.max_startups, addr
                        );
                        continue;
                    }
                }
            };

            // Handle connection
            let config = self.config.clone();
            let connections = self.connections.clone();

            let addr_str = addr.to_string();
            tokio::spawn(async move {
                if let Err(e) = handle_connection(stream, config, connections, &addr_str, startup).await {
                    log::error!("Connection error: {}", e);
                }
            });
        }
    }
}

/// One of the connections that are logging in: a place among all of them
/// and one among those of its address, both free again when this is dropped.
struct Startup {
    _place: tokio::sync::OwnedSemaphorePermit,
    source: std::net::IpAddr,
    per_source: Arc<std::sync::Mutex<HashMap<std::net::IpAddr, usize>>>,
}

impl Drop for Startup {
    fn drop(&mut self) {
        let mut counts = self.per_source.lock().unwrap_or_else(|e| e.into_inner());
        match counts.get_mut(&self.source) {
            Some(n) if *n > 1 => *n -= 1,
            _ => {
                counts.remove(&self.source);
            }
        }
    }
}

/// What the connections of `addr` are counted under while they log in: the
/// address itself, or for IPv6 its /64, which is what one machine is
/// usually given and can take any address of.
fn startup_source(addr: std::net::IpAddr) -> std::net::IpAddr {
    match addr {
        std::net::IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => std::net::IpAddr::V4(v4),
            None => {
                let s = v6.segments();
                std::net::IpAddr::V6(std::net::Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
            }
        },
        v4 => v4,
    }
}

/// The key of one connection in the server's table: the login name and a
/// number no other connection of this process has. Never the login name
/// alone: until 0.6.0 the table was keyed by it, so a second connection of
/// the same account replaced the first one's entry (its channels and their
/// terminal settings), and the end of either connection removed the entry
/// for both.
fn connection_key(username: &str) -> String {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    format!("{}#{}", username, NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed))
}

/// One entry of a table of connections, taken out when this is dropped:
/// at the end of the connection's task, and also when that task ends with
/// a panic. Until 0.8.0 a panic while a connection was being served left
/// its entry (and with it the connection itself) in the table for good,
/// and `max_connections` such entries refused every new connection.
struct Registered<T: Send + 'static> {
    connections: Arc<Mutex<HashMap<String, T>>>,
    key: String,
}

impl<T: Send + 'static> Drop for Registered<T> {
    fn drop(&mut self) {
        let key = std::mem::take(&mut self.key);
        let removed_now = match self.connections.try_lock() {
            Ok(mut connections) => {
                connections.remove(&key);
                true
            }
            Err(_) => false,
        };
        if !removed_now {
            // Somebody holds the table this instant: as soon as they let go.
            let connections = self.connections.clone();
            if let Ok(runtime) = tokio::runtime::Handle::try_current() {
                runtime.spawn(async move {
                    connections.lock().await.remove(&key);
                });
            }
        }
    }
}

/// Client connection state
struct ClientConnection {
    _username: String,
    _transport: Transport,
    channels: HashMap<u32, Channel>,
}

/// Channel state
struct Channel {
    _id: u32,
    _channel_type: ChannelType,
    /// PTY info stored from PtyRequest, used when ShellRequest arrives
    pty: Option<PtyInfo>,
    /// X11 display string, set when X11Request is received
    // Not read yet: for the display forwarding that is still to be built.
    #[allow(dead_code)]
    x11_display: Option<X11Display>,
}

/// PTY settings received from PtyRequest
#[derive(Clone)]
struct PtyInfo {
    term: String,
    width: u16,
    height: u16,
}

/// X11 display to set in the shell environment
#[derive(Clone)]
#[allow(dead_code)]
struct X11Display {
    display: String,
}

/// X11 forwarding state for a session channel on the server side.
/// The server listens on localhost:6000+display and forwards connections
/// to the client via X11 channels.
#[derive(Clone)]
#[allow(dead_code)]
struct X11ForwardState {
    display_number: u32,
    auth_protocol: String,
    auth_cookie: String,
    single_connection: bool,
}

/// Agent forwarding state for a session.
/// When the client requests -A, the server creates a Unix socket and
/// sets SSH_AUTH_SOCK in the shell environment. Connections to the socket
/// are forwarded back to the client's local agent.
struct AgentForwardState {
    /// Path to the Unix socket
    socket_path: String,
    /// Listener task handle (for cleanup)
    listener_handle: Option<tokio::task::JoinHandle<()>>,
}

impl AgentForwardState {
    fn cleanup(&mut self) {
        if let Some(handle) = self.listener_handle.take() {
            handle.abort();
        }
        let _ = std::fs::remove_file(&self.socket_path);
        if let Some(dir) = std::path::Path::new(&self.socket_path).parent() {
            let _ = std::fs::remove_dir(dir);
        }
        log::debug!("Cleaned up agent socket: {}", self.socket_path);
    }
}

impl Drop for AgentForwardState {
    fn drop(&mut self) {
        self.cleanup();
    }
}

/// State for remote forwarding listeners on the server side.
/// Tracks active listeners so they can be cancelled and cleaned up.
struct RemoteForwardState {
    listeners: HashMap<(String, u16), tokio::task::JoinHandle<()>>,
    /// The server's setting, for the listeners asked on this connection.
    gateway_ports: GatewayPorts,
}

impl RemoteForwardState {
    fn new(gateway_ports: GatewayPorts) -> Self {
        Self {
            listeners: HashMap::new(),
            gateway_ports,
        }
    }

    /// Abort all active listeners (called on client disconnect)
    fn abort_all(&mut self) {
        for ((host, port), handle) in self.listeners.drain() {
            log::info!("Cancelling remote forward listener on {}:{}", host, port);
            handle.abort();
        }
    }
}

/// Handle a client connection
async fn handle_connection(
    stream: TcpStream,
    config: QsshServerConfig,
    connections: Arc<Mutex<HashMap<String, ClientConnection>>>,
    remote_addr: &str,
    startup: Startup,
) -> Result<()> {
    let audit = &config.audit;
    audit.log("connect", None, Some(remote_addr), None, true).await;

    // Perform handshake with the server's persistent host key: clients pin
    // it, so every connection must present the same one.
    let handshake = ServerHandshake::new(stream, config.host_key.clone())
        .with_qkd_endpoint(config.qkd_endpoint.clone())
        .with_trusted_user_cas(config.trusted_user_ca_keys.clone())
        .with_password_auth(config.password_authentication);
    // The whole handshake, the login included, within the grace time.
    let performed = match tokio::time::timeout(config.login_grace_time, handshake.perform()).await {
        Ok(performed) => performed,
        Err(_) => Err(QsshError::Connection(format!(
            "no login within {} seconds",
            config.login_grace_time.as_secs()
        ))),
    };
    // Logged in or gone: no longer one of the connections that are logging in.
    drop(startup);
    let (transport, username, restrictions) = match performed {
        Ok(result) => {
            audit.log("auth", Some(&result.1), Some(remote_addr), Some("handshake success"), true).await;
            result
        }
        Err(e) => {
            audit.log("auth", None, Some(remote_addr), Some(&format!("handshake failed: {}", e)), false).await;
            return Err(e);
        }
    };

    log::info!("User {} authenticated successfully", username);
    // What the accepted key or certificate restricts binds every request of
    // this connection, to its end.
    if !restrictions.is_none() {
        log::info!(
            "Session of {} is restricted: forced command {}, terminal {}, forwarding {}, agent {}, X11 {}",
            username,
            if restrictions.forced_command.is_some() { "yes" } else { "no" },
            if restrictions.pty { "allowed" } else { "refused" },
            if restrictions.port_forwarding { "allowed" } else { "refused" },
            if restrictions.agent_forwarding { "allowed" } else { "refused" },
            if restrictions.x11_forwarding { "allowed" } else { "refused" },
        );
    }

    // Everything this session starts runs as the login's local account; a
    // daemon that cannot act as it (not root, another account) stops here.
    // The handshake already refuses such logins; this is the second check.
    if let Err(e) = crate::account::Account::lookup(&username)
        .and_then(|account| account.session_identity())
    {
        audit.log("session", Some(&username), Some(remote_addr), Some(&format!("refused: {}", e)), false).await;
        return Err(e);
    }
    
    // Create connection state, under a key of its own.
    let conn_key = connection_key(&username);
    let connection = ClientConnection {
        _username: username.clone(),
        _transport: transport.clone(),
        channels: HashMap::new(),
    };
    
    // Store connection
    {
        let mut conns = connections.lock().await;
        // Asked again here, where the connection is counted: the question
        // at `accept` was answered before the login, and any number of
        // connections that were logging in then could all be let in.
        if conns.len() >= config.max_connections {
            drop(conns);
            audit.log("session", Some(&username), Some(remote_addr), Some("refused: connection limit reached"), false).await;
            return Err(QsshError::Connection(format!(
                "connection limit reached, {} logged in and is refused", username
            )));
        }
        conns.insert(conn_key.clone(), connection);
    }
    // Taken out of the table again however this task ends.
    let _registered = Registered { connections: connections.clone(), key: conn_key.clone() };

    // Remote forward state for this connection
    let remote_forward_state = Arc::new(Mutex::new(RemoteForwardState::new(config.gateway_ports)));
    // Channel router: shared between shell handler and remote forward connections
    let channel_router = ForwardedChannelRouter::new();
    // X11 forwarding state: set when client sends X11Request
    let x11_state: Arc<Mutex<Option<X11ForwardState>>> = Arc::new(Mutex::new(None));
    // Agent forwarding state: set when client sends AgentForwardRequest (-A)
    let agent_state: Arc<Mutex<Option<AgentForwardState>>> = Arc::new(Mutex::new(None));

    // Handle messages
    loop {
        log::debug!("Main loop waiting for message...");
        match transport.receive_message::<Message>().await {
            Ok(msg) => {
                log::debug!("Main loop received message: {:?}",
                    match &msg {
                        Message::Channel(ChannelMessage::ShellRequest { .. }) => "ShellRequest",
                        Message::Channel(ChannelMessage::Data { .. }) => "Data",
                        _ => "Other"
                    });

                if let Err(e) = handle_client_message(
                    msg, &transport, &username, &conn_key, &restrictions, &connections,
                    &remote_forward_state, &channel_router,
                    &x11_state, &agent_state, audit,
                ).await {
                    // Check if this is the special shell completion signal
                    if let QsshError::Protocol(ref msg) = e {
                        if msg == "SHELL_SESSION_COMPLETE" {
                            log::info!("Shell session completed normally");
                            break;
                        }
                    }
                    log::error!("Error handling message: {}", e);
                    break;
                }
            }
            Err(e) => {
                log::error!("Transport error: {}", e);
                break;
            }
        }
    }

    // Clean up remote forward listeners
    {
        let mut rfs = remote_forward_state.lock().await;
        rfs.abort_all();
    }
    // Every forward of this connection sees the end of its channel and
    // closes its TCP connection.
    channel_router.clear().await;
    // Whoever still waits for room on a channel of this connection will
    // never get any: tell them. (A command whose output the client had
    // stopped reading would otherwise wait for ever: its output pump for
    // room, the command for the pump.)
    transport.flow().over();

    // Clean up agent forwarding socket
    {
        let mut afs = agent_state.lock().await;
        if let Some(ref mut state) = *afs {
            state.cleanup();
        }
    }

    // Remove connection
    {
        let mut conns = connections.lock().await;
        conns.remove(&conn_key);
    }

    audit.log("disconnect", Some(&username), Some(remote_addr), None, true).await;
    log::info!("User {} disconnected", username);

    Ok(())
}

/// Handle client message
#[allow(clippy::too_many_arguments)]
async fn handle_client_message(
    msg: Message,
    transport: &Transport,
    username: &str,
    conn_key: &str,
    restrictions: &Restrictions,
    connections: &Arc<Mutex<HashMap<String, ClientConnection>>>,
    remote_forward_state: &Arc<Mutex<RemoteForwardState>>,
    channel_router: &ForwardedChannelRouter,
    x11_state: &Arc<Mutex<Option<X11ForwardState>>>,
    agent_state: &Arc<Mutex<Option<AgentForwardState>>>,
    audit: &AuditLogger,
) -> Result<()> {
    match msg {
        Message::Channel(channel_msg) => {
            handle_channel_message(channel_msg, transport, username, conn_key, restrictions, connections, remote_forward_state, channel_router, x11_state, agent_state, audit).await?;
        }
        Message::GlobalRequest(req) => {
            handle_global_request(req, transport, username, restrictions, remote_forward_state, channel_router).await?;
        }
        Message::Disconnect(d) => {
            log::info!("Client {} disconnecting: {}", username, d.description);
            return Err(QsshError::Connection("Client disconnected".into()));
        }
        Message::Ping(nonce) => {
            transport.send_message(&Message::Pong(nonce)).await?;
        }
        Message::Rekey(_) => {
            // Protocol 0.1 in-band rekey: cleartext shares and a one-shot key
            // switch. Refused; 0.2 peers never send it (the transport handles
            // RekeyInit/RekeyReply/NewKeys before messages reach this loop).
            log::warn!("Client {} sent a legacy (0.1) rekey; refused", username);
            return Err(QsshError::Protocol("Legacy rekey is not supported".into()));
        }
        _ => {
            log::debug!("Unhandled message from {}", username);
        }
    }
    Ok(())
}

/// Handle a global request from the client (e.g., TcpipForward for -R)
async fn handle_global_request(
    req: GlobalRequestMessage,
    transport: &Transport,
    username: &str,
    restrictions: &Restrictions,
    remote_forward_state: &Arc<Mutex<RemoteForwardState>>,
    channel_router: &ForwardedChannelRouter,
) -> Result<()> {
    match req.request_type {
        GlobalRequestType::TcpipForward { bind_host, bind_port } => {
            log::info!("User {} requesting tcpip-forward on {}:{}", username, bind_host, bind_port);

            if !restrictions.port_forwarding {
                log::warn!("Refused: the key of {} may not forward ports", username);
                if req.want_reply {
                    transport.send_message(&Message::GlobalRequestFailure).await?;
                }
                return Ok(());
            }

            // The listener is opened by qsshd. Ports below 1024 are for root
            // only, as with OpenSSH: a root qsshd must not open them for
            // another account.
            let is_root_login = crate::account::Account::lookup(username)
                .map(|a| a.uid == 0)
                .unwrap_or(false);
            if bind_port != 0 && bind_port < 1024 && !is_root_login {
                log::warn!("Refused remote forward of privileged port {} for {}", bind_port, username);
                if req.want_reply {
                    transport.send_message(&Message::GlobalRequestFailure).await?;
                }
                return Ok(());
            }

            let gateway_ports = remote_forward_state.lock().await.gateway_ports;
            let (bind_addr, narrowed) = remote_forward_bind(&bind_host, bind_port, gateway_ports);
            if narrowed {
                log::warn!(
                    "Remote forward asked on {}:{}: qsshd listens on its own machine only ({}), by its setting",
                    bind_host, bind_port, bind_addr
                );
            }

            // Try to bind the listener
            match TcpListener::bind(&bind_addr).await {
                Ok(listener) => {
                    let actual_port = listener.local_addr()
                        .map(|a| a.port())
                        .unwrap_or(bind_port);

                    log::info!("Remote forward listener bound on {} (actual port {})", bind_addr, actual_port);

                    // Reply success
                    if req.want_reply {
                        transport.send_message(&Message::GlobalRequestSuccess(
                            GlobalRequestSuccessMessage { bound_port: actual_port }
                        )).await?;
                    }

                    // Spawn the accept loop
                    let transport_clone = transport.clone();
                    let router_clone = channel_router.clone();
                    let bind_host_clone = bind_host.clone();
                    let handle = tokio::spawn(async move {
                        handle_remote_forward_listener(
                            listener, transport_clone, router_clone,
                            bind_host_clone, actual_port,
                        ).await;
                    });

                    // Store the listener handle for cleanup
                    let mut rfs = remote_forward_state.lock().await;
                    rfs.listeners.insert((bind_host, actual_port), handle);
                }
                Err(e) => {
                    log::error!("Failed to bind remote forward on {}: {}", bind_addr, e);
                    if req.want_reply {
                        transport.send_message(&Message::GlobalRequestFailure).await?;
                    }
                }
            }
        }
        GlobalRequestType::CancelTcpipForward { bind_host, bind_port } => {
            log::info!("User {} cancelling tcpip-forward on {}:{}", username, bind_host, bind_port);

            let mut rfs = remote_forward_state.lock().await;
            if let Some(handle) = rfs.listeners.remove(&(bind_host.clone(), bind_port)) {
                handle.abort();
                log::info!("Cancelled remote forward on {}:{}", bind_host, bind_port);
                if req.want_reply {
                    transport.send_message(&Message::GlobalRequestSuccess(
                        GlobalRequestSuccessMessage { bound_port: bind_port }
                    )).await?;
                }
            } else {
                log::warn!("No active remote forward on {}:{}", bind_host, bind_port);
                if req.want_reply {
                    transport.send_message(&Message::GlobalRequestFailure).await?;
                }
            }
        }
    }
    Ok(())
}

/// Accept loop for a remote-forwarded port on the server.
/// For each incoming TCP connection, opens a ForwardedTcpip channel back to the client
/// and bridges data bidirectionally.
async fn handle_remote_forward_listener(
    listener: TcpListener,
    transport: Transport,
    channel_router: ForwardedChannelRouter,
    bind_host: String,
    bind_port: u16,
) {
    loop {
        match listener.accept().await {
            Ok((stream, peer_addr)) => {
                log::info!("Remote forward connection from {} on {}:{}", peer_addr, bind_host, bind_port);

                let transport = transport.clone();
                let router = channel_router.clone();
                let bind_host = bind_host.clone();
                let originator_host = peer_addr.ip().to_string();
                let originator_port = peer_addr.port();

                tokio::spawn(async move {
                    if let Err(e) = handle_remote_forward_connection(
                        stream, transport, router, bind_host, bind_port,
                        originator_host, originator_port,
                    ).await {
                        log::error!("Remote forward connection error: {}", e);
                    }
                });
            }
            Err(e) => {
                log::error!("Remote forward accept error on {}:{}: {}", bind_host, bind_port, e);
                break;
            }
        }
    }
}

/// Handle a single connection to a remote-forwarded port.
/// Opens a ForwardedTcpip channel to the client, registers with the channel router
/// to receive data, then bridges TCP stream <-> channel data bidirectionally.
async fn handle_remote_forward_connection(
    tcp_stream: TcpStream,
    transport: Transport,
    channel_router: ForwardedChannelRouter,
    bind_host: String,
    bind_port: u16,
    originator_host: String,
    originator_port: u16,
) -> Result<()> {
    // A number of the server's own range, never drawn at random.
    let channel_id = crate::port_forward::next_server_forward_channel();

    // Register with router BEFORE sending Open, so we can receive the Accept
    let (data_tx, mut data_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    transport.flow().give_back_by_hand(channel_id);
    channel_router.register(channel_id, data_tx).await;

    // Open a ForwardedTcpip channel to the client
    let open_msg = Message::Channel(ChannelMessage::Open {
        channel_id,
        channel_type: ChannelType::ForwardedTcpip {
            connected_host: bind_host.clone(),
            connected_port: bind_port,
            originator_host: originator_host.clone(),
            originator_port,
        },
        window_size: 1024 * 1024,
        max_packet_size: 32768,
    });

    if let Err(e) = transport.send_message(&open_msg).await {
        channel_router.remove(channel_id).await;
        return Err(e);
    }

    // The client answers when it has reached its target, or failed to: an
    // accept (an empty message through the router) or the channel's close
    // (the router forgets it, and the queue ends).
    let wait = crate::port_forward::FORWARD_CONNECT_TIMEOUT + std::time::Duration::from_secs(10);
    match tokio::time::timeout(wait, data_rx.recv()).await {
        Ok(Some(data)) if data.is_empty() => {
            log::debug!("Client accepted forwarded channel {}", channel_id);
        }
        Ok(None) => {
            return Err(QsshError::Connection("the client could not reach its target".into()));
        }
        _ => {
            channel_router.remove(channel_id).await;
            let _ = transport.send_message(&Message::Channel(ChannelMessage::Close { channel_id })).await;
            return Err(QsshError::Protocol("no accept from the client for a forwarded connection".into()));
        }
    }

    crate::port_forward::bridge(tcp_stream, transport, channel_id, data_rx, channel_router).await;
    Ok(())
}

/// Where the server listens for a client's remote forward, by its
/// `GatewayPorts` setting (the same three values as OpenSSH's):
///
/// - `No` (the default): on its own machine only, whatever was asked;
/// - `Yes`: on every address, whatever was asked;
/// - `ClientSpecified`: where the client asked. Nothing, `localhost` or a
///   loopback address is its own machine; `*`, `0.0.0.0` or `::` every
///   address; another address of this machine, that address. A name that
///   is not an address is not looked up: its own machine.
///
/// `true`: the request named something wider and was narrowed.
fn remote_forward_bind(bind_host: &str, bind_port: u16, gateway_ports: GatewayPorts) -> (String, bool) {
    let host = bind_host.trim_start_matches('[').trim_end_matches(']');
    let address: Option<std::net::IpAddr> = match host {
        "" | "localhost" => Some(std::net::Ipv4Addr::LOCALHOST.into()),
        "*" => Some(std::net::Ipv4Addr::UNSPECIFIED.into()),
        other => other.parse().ok(),
    };
    let own_machine = |address: Option<std::net::IpAddr>| match address {
        Some(std::net::IpAddr::V6(a)) if a.is_loopback() => format!("[::1]:{}", bind_port),
        _ => format!("127.0.0.1:{}", bind_port),
    };
    let asked_own_machine = address.is_some_and(|a| a.is_loopback());
    match gateway_ports {
        GatewayPorts::No => (own_machine(address), !asked_own_machine),
        GatewayPorts::Yes => (format!("0.0.0.0:{}", bind_port), false),
        GatewayPorts::ClientSpecified => match address {
            Some(a) if !a.is_loopback() => (std::net::SocketAddr::new(a, bind_port).to_string(), false),
            Some(a) => (own_machine(Some(a)), false),
            None => (own_machine(None), true),
        },
    }
}

/// Reach the target of a forward the client asked for and carry the
/// channel, in a task of its own. `accept`: the window and packet sizes to
/// answer the channel's opening with once the target is reached (`None`
/// when the channel was already accepted). A target that cannot be reached
/// closes the channel.
///
/// Until 0.6.0 the connection to the target was made inside the
/// connection's message loop: while an address did not answer, nothing
/// else of the session moved, not even a key typed in its shell.
async fn start_direct_forward(
    channel_id: u32,
    target_addr: String,
    accept: Option<(u32, u32)>,
    transport: &Transport,
    channel_router: &ForwardedChannelRouter,
) {
    // Registered now, so that nothing sent on the channel is lost while
    // the target is being reached.
    let (data_tx, data_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    transport.flow().give_back_by_hand(channel_id);
    channel_router.register(channel_id, data_tx).await;
    let transport = transport.clone();
    let router = channel_router.clone();
    tokio::spawn(async move {
        let reached = tokio::time::timeout(
            crate::port_forward::FORWARD_CONNECT_TIMEOUT,
            TcpStream::connect(&target_addr),
        )
        .await;
        let stream = match reached {
            Ok(Ok(stream)) => stream,
            failed => {
                match failed {
                    Ok(Err(e)) => log::error!("Failed to connect to {}: {}", target_addr, e),
                    _ => log::error!("No answer from {}", target_addr),
                }
                router.remove(channel_id).await;
                let _ = transport.send_message(&Message::Channel(ChannelMessage::Close { channel_id })).await;
                return;
            }
        };
        if let Some((window_size, max_packet_size)) = accept {
            let accept = Message::Channel(ChannelMessage::Accept {
                channel_id,
                sender_channel: channel_id,
                window_size,
                max_packet_size,
            });
            if transport.send_message(&accept).await.is_err() {
                router.remove(channel_id).await;
                return;
            }
        }
        crate::port_forward::bridge(stream, transport, channel_id, data_rx, router).await;
    });
}

/// Handle channel message
#[allow(clippy::too_many_arguments)]
async fn handle_channel_message(
    msg: ChannelMessage,
    transport: &Transport,
    username: &str,
    conn_key: &str,
    restrictions: &Restrictions,
    connections: &Arc<Mutex<HashMap<String, ClientConnection>>>,
    remote_forward_state: &Arc<Mutex<RemoteForwardState>>,
    channel_router: &ForwardedChannelRouter,
    x11_state: &Arc<Mutex<Option<X11ForwardState>>>,
    agent_state: &Arc<Mutex<Option<AgentForwardState>>>,
    audit: &AuditLogger,
) -> Result<()> {
    match msg {
        ChannelMessage::Open { channel_id, channel_type, window_size, max_packet_size } => {
            log::info!("User {} opening channel {} ({:?})", username, channel_id, channel_type);

            // Handle DirectTcpip channel opens (local port forwarding, -L)
            if let ChannelType::DirectTcpip { ref host, port, .. } = channel_type {
                if !restrictions.port_forwarding {
                    log::warn!("Refused: the key of {} may not forward ports ({}:{})", username, host, port);
                    audit.log("forward", Some(username), None, Some("refused: the key may not forward ports"), false).await;
                    transport.send_message(&Message::Channel(ChannelMessage::Close { channel_id })).await?;
                    return Ok(());
                }
                let target_addr = format!("{}:{}", host, port);
                log::info!("DirectTcpip forward: connecting to {}", target_addr);
                start_direct_forward(
                    channel_id, target_addr, Some((window_size, max_packet_size)),
                    transport, channel_router,
                ).await;

                // Store channel
                let mut conns = connections.lock().await;
                if let Some(conn) = conns.get_mut(conn_key) {
                    conn.channels.insert(channel_id, Channel {
                        _id: channel_id,
                        _channel_type: channel_type,
                        pty: None,
                        x11_display: None,
                    });
                }
                return Ok(());
            }

            // Accept channel (non-DirectTcpip)
            let accept = Message::Channel(ChannelMessage::Accept {
                channel_id,
                sender_channel: channel_id,
                window_size,
                max_packet_size,
            });

            transport.send_message(&accept).await?;

            // Store channel
            let mut conns = connections.lock().await;
            if let Some(conn) = conns.get_mut(conn_key) {
                conn.channels.insert(channel_id, Channel {
                    _id: channel_id,
                    _channel_type: channel_type,
                    pty: None,
                    x11_display: None,
                });
            }
        }
        ChannelMessage::Accept { channel_id, .. } => {
            // Route Accept to forwarded channel handlers (for -R)
            if channel_router.has_channel(channel_id).await {
                log::debug!("Routing Accept for forwarded channel {} via router", channel_id);
                channel_router.route_data(channel_id, Vec::new()).await;
            }
        }
        ChannelMessage::Data { channel_id, data } => {
            // Route to forwarded channel handler if registered
            if channel_router.has_channel(channel_id).await {
                channel_router.route_data(channel_id, data).await;
            } else {
                log::debug!("User {} sent {} bytes on channel {}", username, data.len(), channel_id);
            }
        }
        ChannelMessage::Eof { channel_id } => {
            if channel_router.has_channel(channel_id).await {
                channel_router.remove(channel_id).await;
            }
        }
        ChannelMessage::Close { channel_id } => {
            log::info!("User {} closing channel {}", username, channel_id);

            // Route to forwarded channel handler if registered
            if channel_router.has_channel(channel_id).await {
                channel_router.remove(channel_id).await;
            }

            // Remove channel
            let mut conns = connections.lock().await;
            if let Some(conn) = conns.get_mut(conn_key) {
                conn.channels.remove(&channel_id);
            }
        }
        ChannelMessage::PtyRequest { channel_id, term, width_chars, height_chars, .. } => {
            log::info!("User {} requesting PTY on channel {} ({}x{} {})",
                username, channel_id, width_chars, height_chars, term);

            if !restrictions.pty {
                log::warn!("Refused: the key of {} may not have a terminal", username);
                refuse_request(transport, channel_id, "pty", "this key may not have a terminal").await?;
                return Ok(());
            }

            // Store PTY settings for use when ShellRequest arrives
            {
                let mut conns = connections.lock().await;
                if let Some(conn) = conns.get_mut(conn_key) {
                    if let Some(ch) = conn.channels.get_mut(&channel_id) {
                        ch.pty = Some(PtyInfo {
                            term: term.clone(),
                            width: width_chars as u16,
                            height: height_chars as u16,
                        });
                    }
                }
            }

            // Acknowledge with success
            let success = Message::Channel(ChannelMessage::Data {
                channel_id,
                data: vec![0], // Success indicator
            });
            transport.send_message(&success).await?;
        }
        ChannelMessage::ShellRequest { channel_id } => {
            log::info!("User {} requesting shell on channel {}", username, channel_id);

            // Get PTY dimensions from stored channel info
            let pty_info = {
                let conns = connections.lock().await;
                conns.get(conn_key)
                    .and_then(|conn| conn.channels.get(&channel_id))
                    .and_then(|ch| ch.pty.clone())
            };
            let (term, width, height) = match pty_info {
                Some(info) => (info.term, info.width, info.height),
                None => ("xterm-256color".to_string(), 80, 24),
            };

            // A key that may not have a terminal gets what it asks for on
            // pipes: its forced command if it has one, the account's shell
            // reading its input otherwise.
            if !restrictions.pty {
                audit.log("shell", Some(username), None, Some("without a terminal: the key may not have one"), true).await;
                let agent_socket = agent_state.lock().await.as_ref().map(|a| a.socket_path.clone());
                start_on_pipes(
                    channel_id, restrictions.forced_command.clone(), None, agent_socket,
                    transport, username, audit, channel_router,
                ).await;
                return Ok(());
            }
            if restrictions.forced_command.is_some() {
                log::info!("The key of {} has a forced command: it runs in place of the shell", username);
                audit.log("shell", Some(username), None, Some("the key's forced command runs in place of the shell"), true).await;
            }

            // Spawn real shell session
            match ShellSessionThread::new(
                channel_id,
                transport.clone(),
                username.to_string(),
                Some(term),
                width,
                height,
                restrictions.forced_command.clone(),
            ).await {
                Ok(mut session) => {
                    log::info!("Starting shell session for user {} on channel {}", username, channel_id);
                    log::info!("Shell handler taking over transport - running inline");

                    // The forwarded agent's socket, under the name qssh's
                    // tools read. Not SSH_AUTH_SOCK: this agent does not
                    // speak OpenSSH's agent protocol, and OpenSSH's tools
                    // would try to.
                    {
                        let afs = agent_state.lock().await;
                        if let Some(ref state) = *afs {
                            session.set_env("QSSH_AUTH_SOCK", &state.socket_path);
                            log::info!("Agent forwarding: QSSH_AUTH_SOCK={}", state.socket_path);
                        }
                    }

                    // Give the shell handler the channel router so it can dispatch
                    // forwarded channel messages (for -R remote port forwarding)
                    let (_fwd_tx, _fwd_rx) = mpsc::channel(16);
                    session.set_channel_router(channel_router.clone(), _fwd_tx);

                    // The shell's loop reads the connection from here on.
                    // What it reads that is not the shell's is served
                    // beside it, as it is without a shell: forwards opened
                    // now, commands on other channels, pings.
                    let (others_tx, others_rx) = mpsc::channel::<Message>(256);
                    session.set_other_messages(others_tx);
                    let beside = tokio::spawn(serve_beside_shell(
                        others_rx,
                        transport.clone(),
                        username.to_string(),
                        conn_key.to_string(),
                        restrictions.clone(),
                        connections.clone(),
                        remote_forward_state.clone(),
                        channel_router.clone(),
                        x11_state.clone(),
                        agent_state.clone(),
                        audit.clone(),
                    ));

                    // Run the shell handler inline - this blocks until shell exits
                    // This ensures the main loop doesn't try to read from transport
                    if let Err(e) = session.run().await {
                        log::error!("Shell session error: {}", e);
                    }
                    beside.abort();
                    log::info!("Shell session ended - returning special error to signal shell completion");
                    
                    // Return a special error to signal that shell has completed
                    // This will break the main loop but won't be treated as an error
                    return Err(QsshError::Protocol("SHELL_SESSION_COMPLETE".into()));
                }
                Err(e) => {
                    log::error!("Failed to spawn shell: {}", e);
                    let error_msg = format!("Failed to spawn shell: {}\n", e).into_bytes();
                    let response = Message::Channel(ChannelMessage::Data {
                        channel_id,
                        data: error_msg,
                    });
                    transport.send_message(&response).await?;
                }
            }
        }
        ChannelMessage::ExecRequest { channel_id, command } => {
            // What a command says is not written at the ordinary level,
            // as with OpenSSH: a command line can carry a secret (a token,
            // a password given as an argument), and a log is read by more
            // people than the account. The log says that a command ran and
            // how long it is; the audit record adds its fingerprint, which
            // lets someone who has the text prove it is the one that ran.
            // The text itself is shown at the debug level (`qsshd -v`).
            // (Until 0.7.0 both held the whole text.)
            let described = describe_command(&command);
            log::info!("User {} exec on channel {}: {}", username, channel_id, described);
            log::debug!("User {} exec on channel {}, the command: {}", username, channel_id, command);
            audit.log("exec", Some(username), None, Some(&described), true).await;

            // A key with a forced command runs that command, whatever was
            // asked; what was asked is handed to it in its environment.
            let (run, asked) = match &restrictions.forced_command {
                Some(forced) => {
                    log::info!("The key of {} has a forced command: it runs in place of what was asked", username);
                    audit.log("exec", Some(username), None, Some("the key's forced command runs in place of what was asked"), true).await;
                    (forced.clone(), Some(command))
                }
                None => (command, None),
            };
            let agent_socket = agent_state.lock().await.as_ref().map(|a| a.socket_path.clone());
            start_on_pipes(channel_id, Some(run), asked, agent_socket, transport, username, audit, channel_router).await;
        }
        ChannelMessage::SubsystemRequest { channel_id, subsystem } => {
            log::info!("User {} requesting subsystem '{}' on channel {}", username, subsystem, channel_id);

            // A key with a forced command runs that command and nothing
            // else: file transfer would walk around it.
            if restrictions.forced_command.is_some() {
                log::warn!("Refused: the key of {} has a forced command, so no subsystem", username);
                audit.log("subsystem", Some(username), None, Some("refused: the key has a forced command"), false).await;
                transport.send_message(&Message::Channel(ChannelMessage::Data {
                    channel_id,
                    data: b"Refused: this key runs one command only\n".to_vec(),
                })).await?;
                transport.send_message(&Message::Channel(ChannelMessage::Eof { channel_id })).await?;
                return Ok(());
            }

            // Handle subsystem request
            handle_subsystem_request(channel_id, subsystem, transport, username).await?;
        }
        ChannelMessage::X11Request { channel_id, single_connection, auth_protocol, auth_cookie, screen_number } => {
            log::info!("User {} requesting X11 forwarding on channel {} (screen {})",
                username, channel_id, screen_number);

            if !restrictions.x11_forwarding {
                log::warn!("Refused: the key of {} may not forward a display", username);
                refuse_request(transport, channel_id, "x11-forwarding", "this key may not forward a display").await?;
                return Ok(());
            }

            // Not carried in this version, and said so. What stood here
            // until 0.7.0 opened a listener and, for each program that
            // connected to it, read the session's connection beside the
            // session's own reader (whichever read first took the other's
            // messages) on a channel no client ever answered: no display
            // was ever forwarded, and a session could be damaged by
            // trying. A display forwarded for real is still to be built.
            let _ = (single_connection, auth_protocol, auth_cookie, screen_number, x11_state, connections, conn_key);
            log::warn!("Refused: X11 forwarding is not available in this version (asked by {})", username);
            refuse_request(
                transport,
                channel_id,
                "x11-forwarding",
                "X11 forwarding is not available in this version of qsshd",
            )
            .await?;
        }
        ChannelMessage::ForwardRequest { channel_id, remote_host, remote_port } => {
            // Handle ForwardRequest for DirectTcpIp channels (sent after Channel::Open with DirectTcpIp variant)
            let target_addr = format!("{}:{}", remote_host, remote_port);
            log::info!("User {} ForwardRequest on channel {}: {}", username, channel_id, target_addr);

            if !restrictions.port_forwarding {
                log::warn!("Refused: the key of {} may not forward ports ({})", username, target_addr);
                audit.log("forward", Some(username), None, Some("refused: the key may not forward ports"), false).await;
                transport.send_message(&Message::Channel(ChannelMessage::Close { channel_id })).await?;
                return Ok(());
            }

            start_direct_forward(channel_id, target_addr, None, transport, channel_router).await;
        }
        ChannelMessage::AgentForwardRequest { channel_id } => {
            log::info!("User {} requesting agent forwarding on channel {}", username, channel_id);

            if !restrictions.agent_forwarding {
                log::warn!("Refused: the key of {} may not forward an agent", username);
                audit.log("agent_forward", Some(username), None, Some("refused: the key may not forward an agent"), false).await;
                refuse_request(transport, channel_id, "agent-forwarding", "this key may not forward an agent").await?;
                return Ok(());
            }
            audit.log("agent_forward", Some(username), None, None, true).await;

            // A new private directory per request (never an existing one:
            // the name is unpredictable and creation fails if it exists).
            // It becomes the account's, so that its shell can reach the
            // socket, but only once the socket is in it and is the
            // account's too: see below.
            let account = crate::account::Account::lookup(username)?;
            let socket_dir = {
                use std::os::unix::fs::DirBuilderExt;
                let mut suffix = [0u8; 8];
                rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut suffix);
                let dir = format!("/tmp/qssh-agent-{}-{}", std::process::id(), hex::encode(suffix));
                std::fs::DirBuilder::new().mode(0o700).create(&dir)?;
                dir
            };
            let socket_path = format!("{}/agent.{}", socket_dir, channel_id);

            // Bind listener
            match tokio::net::UnixListener::bind(&socket_path) {
                Ok(listener) => {
                    // Owner only, and the owner is the account.
                    {
                        use std::os::unix::fs::PermissionsExt;
                        let _ = std::fs::set_permissions(
                            &socket_path,
                            std::fs::Permissions::from_mode(0o600),
                        );
                    }
                    // The socket first, the directory last. While the
                    // directory is the daemon's alone nobody else can put
                    // anything in it. Until 0.8.0 the directory was given
                    // away first: the account could then replace the socket
                    // by a link to any file between the moment the daemon
                    // made it and the moment the daemon changed its mode
                    // and its owner, and a daemon that runs as root handed
                    // that file to the account.
                    account.give(std::path::Path::new(&socket_path))?;
                    account.give(std::path::Path::new(&socket_dir))?;

                    log::info!("Agent forwarding socket created: {}", socket_path);

                    // Notify client of success
                    let success = Message::Channel(ChannelMessage::AgentForwardSuccess {
                        channel_id,
                        socket_path: socket_path.clone(),
                    });
                    transport.send_message(&success).await?;

                    // Each connection to the socket is carried to the
                    // client's agent on a channel of its own, like a
                    // forwarded port: a number of the server's range, the
                    // channel known to the router before it is opened, and
                    // nothing sent before the client accepts it. (Until
                    // 0.7.0 each connection read the session's connection
                    // itself, beside the session's own reader: whichever
                    // read first took the other's messages.)
                    let transport_agent = transport.clone();
                    let router_agent = channel_router.clone();
                    let socket_path_clone = socket_path.clone();
                    let handle = tokio::spawn(async move {
                        loop {
                            match listener.accept().await {
                                Ok((stream, _)) => {
                                    let t = transport_agent.clone();
                                    let r = router_agent.clone();
                                    tokio::spawn(async move {
                                        if let Err(e) = carry_agent_connection(stream, t, r).await {
                                            log::debug!("Agent connection not carried: {}", e);
                                        }
                                    });
                                }
                                Err(e) => {
                                    log::debug!("Agent listener ended: {}", e);
                                    break;
                                }
                            }
                        }
                        // Cleanup socket on exit
                        let _ = std::fs::remove_file(&socket_path_clone);
                    });

                    // Store state
                    let mut afs = agent_state.lock().await;
                    *afs = Some(AgentForwardState {
                        socket_path: socket_path.clone(),
                        listener_handle: Some(handle),
                    });
                }
                Err(e) => {
                    log::error!("Failed to create agent socket: {}", e);
                    let _ = std::fs::remove_dir(&socket_dir);
                }
            }
        }
        _ => {
            log::debug!("Unhandled channel message from {}", username);
        }
    }
    Ok(())
}


/// Handle subsystem request
async fn handle_subsystem_request(
    channel_id: u32,
    subsystem: String,
    transport: &Transport,
    username: &str,
) -> Result<()> {
    match subsystem.as_str() {
        "sftp" => {
            log::info!("Starting SFTP subsystem for user {}", username);

            // Create SFTP subsystem
            // SFTP runs inside qsshd, so it is only served when qsshd
            // already runs as the account. A root qsshd does not serve SFTP
            // to other accounts: it would read and write files as root
            // (CBOM finding 3). Shell and exec switch identity per process.
            let account = match crate::account::Account::lookup(username)
                .and_then(|a| a.session_identity().map(|id| (a, id)))
            {
                Ok((account, crate::account::SessionIdentity::AlreadyThisAccount)) => account,
                Ok((_, crate::account::SessionIdentity::SwitchFromRoot)) | Err(_) => {
                    log::warn!("SFTP refused for {}: qsshd does not run as that account", username);
                    let error_msg = b"SFTP is only available when qsshd runs as the logged-in account\n".to_vec();
                    transport.send_message(&Message::Channel(ChannelMessage::Data {
                        channel_id,
                        data: error_msg,
                    })).await?;
                    transport.send_message(&Message::Channel(ChannelMessage::Eof { channel_id })).await?;
                    return Ok(());
                }
            };
            let mut sftp = crate::subsystems::sftp::SftpSubsystem::new_for_account(
                username.to_string(),
                account.home.clone(),
            );

            // Run SFTP subsystem
            if let Err(e) = sftp.run(channel_id, transport.clone()).await {
                log::error!("SFTP subsystem error: {}", e);
                let error_msg = format!("SFTP subsystem failed: {}\n", e).into_bytes();
                let response = Message::Channel(ChannelMessage::Data {
                    channel_id,
                    data: error_msg,
                });
                transport.send_message(&response).await?;
            }

            // Send EOF when subsystem ends
            let eof = Message::Channel(ChannelMessage::Eof { channel_id });
            transport.send_message(&eof).await?;
        }
        _ => {
            log::warn!("Unknown subsystem requested: {}", subsystem);
            let error_msg = format!("Subsystem '{}' not supported\n", subsystem).into_bytes();
            let response = Message::Channel(ChannelMessage::Data {
                channel_id,
                data: error_msg,
            });
            transport.send_message(&response).await?;
        }
    }

    Ok(())
}

/// Serve, while a shell holds the connection's reader, the messages that
/// are not the shell's. One shell per connection: a second request for one
/// is refused, since two loops cannot read one connection.
///
/// (Boxed: serving a message can start a shell, which starts this.)
#[allow(clippy::too_many_arguments)]
fn serve_beside_shell(
    mut others: mpsc::Receiver<Message>,
    transport: Transport,
    username: String,
    conn_key: String,
    restrictions: Restrictions,
    connections: Arc<Mutex<HashMap<String, ClientConnection>>>,
    remote_forward_state: Arc<Mutex<RemoteForwardState>>,
    channel_router: ForwardedChannelRouter,
    x11_state: Arc<Mutex<Option<X11ForwardState>>>,
    agent_state: Arc<Mutex<Option<AgentForwardState>>>,
    audit: AuditLogger,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> {
    Box::pin(async move {
        while let Some(msg) = others.recv().await {
            if let Message::Channel(ChannelMessage::ShellRequest { channel_id }) = &msg {
                log::warn!("User {} asked for a second shell on channel {}: refused", username, channel_id);
                let _ = refuse_request(&transport, *channel_id, "shell", "this connection already has a shell").await;
                continue;
            }
            if let Err(e) = handle_client_message(
                msg, &transport, &username, &conn_key, &restrictions, &connections,
                &remote_forward_state, &channel_router, &x11_state, &agent_state, &audit,
            ).await {
                log::debug!("beside the shell of {}: {}", username, e);
            }
        }
    })
}

/// What the log and the audit record say of a command: its length and its
/// fingerprint (SHA3-256, the first 16 bytes in hex), never its text.
fn describe_command(command: &str) -> String {
    use sha3::{Digest, Sha3_256};
    let digest = Sha3_256::digest(command.as_bytes());
    let fingerprint: String = digest[..16].iter().map(|b| format!("{:02x}", b)).collect();
    format!("a command of {} bytes, sha3-256 {}", command.len(), fingerprint)
}

/// Tell the client that a request on a channel is refused, and why. The
/// session goes on without what was asked.
async fn refuse_request(transport: &Transport, channel_id: u32, request: &str, reason: &str) -> Result<()> {
    transport
        .send_message(&Message::Channel(ChannelMessage::RequestFailure {
            channel_id,
            request: request.to_string(),
            reason: reason.to_string(),
        }))
        .await
}

/// Start a command (or, with `None`, the account's shell) on pipes, in the
/// background, so that the connection's message loop keeps running (other
/// channels, forwards). What the client sends on this channel from now on
/// is the command's input: the router hands it over, and drops the sender
/// at the client's Eof or Close, which ends the input.
#[allow(clippy::too_many_arguments)]
async fn start_on_pipes(
    channel_id: u32,
    command: Option<String>,
    asked: Option<String>,
    agent_socket: Option<String>,
    transport: &Transport,
    username: &str,
    audit: &AuditLogger,
    channel_router: &ForwardedChannelRouter,
) {
    let transport_exec = transport.clone();
    let username_exec = username.to_string();
    let audit_exec = audit.clone();
    // The command's input waits in a queue that the channel's window
    // bounds: the client gets room back as the command really reads.
    let (stdin_tx, stdin_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    transport.flow().give_back_by_hand(channel_id);
    channel_router.register(channel_id, stdin_tx).await;
    let router_exec = channel_router.clone();
    tokio::spawn(async move {
        if let Err(e) = handle_exec_request(channel_id, command, asked, agent_socket, &transport_exec, &username_exec, &audit_exec, stdin_rx).await {
            log::error!("Exec error for {}: {}", username_exec, e);
        }
        router_exec.remove(channel_id).await;
    });
}

/// The most bytes of a command's output sent in one message.
const EXEC_CHUNK: usize = 16 * 1024;

/// A chunk, with its message around it, must fit a transport message with
/// room to spare: a chunk that did not fit would be refused whole, which is
/// how output over 1 MiB used to vanish. Checked when this is compiled.
const _: () = assert!(EXEC_CHUNK * 4 <= 1024 * 1024);

/// Which of a command's two outputs a chunk comes from.
#[derive(Clone, Copy)]
enum ExecOutput {
    Standard,
    Error,
}

/// Read one output of a command to its end and send it on the channel, a
/// chunk at a time, as it is produced. `false`: the client could not be
/// reached.
async fn pump_exec_output<R>(mut reader: R, which: ExecOutput, transport: Transport, channel_id: u32) -> bool
where
    R: tokio::io::AsyncRead + Unpin,
{
    let mut buf = vec![0u8; EXEC_CHUNK];
    loop {
        match reader.read(&mut buf).await {
            Ok(0) | Err(_) => return true,
            Ok(n) => {
                let data = buf[..n].to_vec();
                let msg = Message::Channel(match which {
                    ExecOutput::Standard => ChannelMessage::Data { channel_id, data },
                    ExecOutput::Error => ChannelMessage::ExtendedData { channel_id, data },
                });
                if transport.send_message(&msg).await.is_err() {
                    return false;
                }
            }
        }
    }
}

/// Handle exec request.
///
/// The command runs with the account's shell and identity (CBOM finding 3:
/// 0.5.0 ran it as the daemon), and its three streams are connected to the
/// channel while it runs:
///
/// - what the client sends as `Data` is the command's standard input, and
///   the client's `Eof` (or `Close`) ends it (`stdin_rx` closes);
/// - its standard output is sent as `Data` and its error output as
///   `ExtendedData`, in chunks of at most [`EXEC_CHUNK`] bytes, as they are
///   produced;
/// - then its exit status, then `Eof`.
///
/// Until protocol 0.4 the command got no input, ran to its end, and its
/// whole output went into one message with the error output mixed in: over
/// the transport's limit of 1 MiB that message was refused and the client
/// received nothing, not even the exit status.
///
/// `command`: what the account's shell runs (`-c`); `None`: the shell
/// itself, reading its commands from the channel (a shell asked for with a
/// key that may not have a terminal). `asked`: under a key's forced command,
/// what the client asked for, handed to the command as
/// `QSSH_ORIGINAL_COMMAND` (and `SSH_ORIGINAL_COMMAND`, the name scripts
/// written for OpenSSH read). `agent_socket`: the socket of the agent the
/// client forwards, if it does, handed over as `QSSH_AUTH_SOCK`.
///
/// Not here: a command whose client went away keeps running until it writes
/// to an output nobody reads; and a process the command leaves behind with
/// the outputs open keeps the channel open, as with OpenSSH.
#[allow(clippy::too_many_arguments)]
async fn handle_exec_request(
    channel_id: u32,
    command: Option<String>,
    asked: Option<String>,
    agent_socket: Option<String>,
    transport: &Transport,
    username: &str,
    audit: &AuditLogger,
    mut stdin_rx: mpsc::UnboundedReceiver<Vec<u8>>,
) -> Result<()> {
    match &command {
        Some(command) => {
            log::info!("User {} executing {}", username, describe_command(command));
            log::debug!("User {} executing: {}", username, command);
        }
        None => log::info!("User {} executing its shell, without a terminal", username),
    }

    let spawned = match crate::account::Account::lookup(username) {
        Ok(account) => {
            let mut cmd = tokio::process::Command::new(&account.shell);
            if let Some(command) = &command {
                cmd.arg("-c").arg(command);
            }
            cmd.stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .kill_on_drop(true);
            // Its own process group, so that what the command starts can be
            // ended with it when the client leaves.
            #[cfg(unix)]
            cmd.process_group(0);
            match account.prepare_command(&mut cmd) {
                Ok(_) => {
                    if let Some(asked) = &asked {
                        cmd.env("QSSH_ORIGINAL_COMMAND", asked).env("SSH_ORIGINAL_COMMAND", asked);
                    }
                    // A forwarded agent is there for commands as for a
                    // shell. (Until 0.7.0 only a shell on a terminal was
                    // told where it is.)
                    if let Some(socket) = &agent_socket {
                        cmd.env("QSSH_AUTH_SOCK", socket);
                    }
                    cmd.spawn().map_err(|e| e.to_string())
                }
                Err(e) => Err(e.to_string()),
            }
        }
        Err(e) => Err(e.to_string()),
    };
    let mut child = match spawned {
        Ok(child) => child,
        Err(e) => {
            let text = format!("Command failed: {}\n", e).into_bytes();
            transport
                .send_message(&Message::Channel(ChannelMessage::ExtendedData { channel_id, data: text }))
                .await?;
            transport
                .send_message(&Message::Channel(ChannelMessage::ExitStatus { channel_id, exit_code: 255 }))
                .await?;
            transport
                .send_message(&Message::Channel(ChannelMessage::Eof { channel_id }))
                .await?;
            return Ok(());
        }
    };

    // The client's bytes to the command's input, until the client ends them.
    //
    // The client is given room back as the command takes its input, and
    // not before: a command that does not read stops the client's sending
    // once the window is used, as with OpenSSH. If the command closes its
    // input while it still runs, what the client goes on sending is thrown
    // away (and counted as taken: the client must not wait for ever).
    let mut child_stdin = child.stdin.take();
    let transport_in = transport.clone();
    let stdin_task = tokio::spawn(async move {
        while let Some(data) = stdin_rx.recv().await {
            if let Some(input) = child_stdin.as_mut() {
                if input.write_all(&data).await.is_err() {
                    child_stdin = None; // the command stopped reading
                }
            }
            transport_in.data_taken(channel_id, data.len()).await;
        }
        // Dropping it is the end of the command's input.
        drop(child_stdin);
    });
    let out_task = child
        .stdout
        .take()
        .map(|r| tokio::spawn(pump_exec_output(r, ExecOutput::Standard, transport.clone(), channel_id)));
    let err_task = child
        .stderr
        .take()
        .map(|r| tokio::spawn(pump_exec_output(r, ExecOutput::Error, transport.clone(), channel_id)));

    // The command ends by itself, or the connection ends first. A command
    // that neither reads nor writes (as `nc` waiting for the far side) would
    // otherwise run for ever after its client left, and this task with it.
    let status = tokio::select! {
        status = child.wait() => status,
        () = transport.flow().ended() => {
            log::info!("The client of {} left before its command ended: the command ends now, or is ended", username);
            end_command_group(&mut child).await
        }
    };
    stdin_task.abort();
    let mut client_reachable = true;
    for task in [out_task, err_task].into_iter().flatten() {
        client_reachable &= task.await.unwrap_or(false);
    }

    let exit_code = match status {
        Ok(status) => status.code().unwrap_or(255) as u32,
        Err(_) => 255,
    };
    audit.log("exec_exit", Some(username), None,
        Some(&format!("exit_code={}", exit_code)), exit_code == 0).await;
    if !client_reachable {
        return Err(QsshError::Connection("the client went away during the command".into()));
    }

    transport
        .send_message(&Message::Channel(ChannelMessage::ExitStatus { channel_id, exit_code }))
        .await?;
    transport
        .send_message(&Message::Channel(ChannelMessage::Eof { channel_id }))
        .await?;
    Ok(())
}


/// How long a command whose client has left is given to end by itself
/// (its input has ended and its output is cut off, which ends most
/// commands) before it is ended.
const LEFT_BEHIND_GRACE: std::time::Duration = std::time::Duration::from_secs(5);

/// End a command whose client has left, and what it started: first the
/// command is given [`LEFT_BEHIND_GRACE`] to end by itself; then SIGHUP to
/// its process group, as a terminal's hangup would, and SIGKILL to what is
/// left two seconds later. Returns the command's status.
async fn end_command_group(child: &mut tokio::process::Child) -> std::io::Result<std::process::ExitStatus> {
    if let Ok(status) = tokio::time::timeout(LEFT_BEHIND_GRACE, child.wait()).await {
        return status;
    }
    #[cfg(unix)]
    let group = child.id().and_then(|id| libc::pid_t::try_from(id).ok());
    #[cfg(unix)]
    if let Some(group) = group {
        // The group was made with the command (`process_group(0)`): its
        // number is the command's own.
        unsafe {
            libc::killpg(group, libc::SIGHUP);
        }
    }
    let status = match tokio::time::timeout(std::time::Duration::from_secs(2), child.wait()).await {
        Ok(status) => status,
        Err(_) => {
            let _ = child.start_kill();
            child.wait().await
        }
    };
    #[cfg(unix)]
    if let Some(group) = group {
        // Whatever of the group outlived the command itself.
        unsafe {
            libc::killpg(group, libc::SIGKILL);
        }
    }
    status
}

/// Carry one connection to a forwarded agent's socket to the client's
/// agent: open a channel, wait for the client to accept it, then bridge.
async fn carry_agent_connection(
    stream: tokio::net::UnixStream,
    transport: Transport,
    channel_router: ForwardedChannelRouter,
) -> Result<()> {
    let channel_id = crate::port_forward::next_server_forward_channel();
    let (data_tx, mut data_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    transport.flow().give_back_by_hand(channel_id);
    channel_router.register(channel_id, data_tx).await;

    let open_msg = Message::Channel(ChannelMessage::Open {
        channel_id,
        channel_type: ChannelType::AgentForward,
        window_size: crate::transport::flow::CHANNEL_WINDOW,
        max_packet_size: 32768,
    });
    if let Err(e) = transport.send_message(&open_msg).await {
        channel_router.remove(channel_id).await;
        return Err(e);
    }
    // The client's accept (an empty message through the router), or its
    // refusal (the channel's close: the queue ends).
    match tokio::time::timeout(crate::port_forward::FORWARD_CONNECT_TIMEOUT, data_rx.recv()).await {
        Ok(Some(data)) if data.is_empty() => {}
        Ok(Some(_)) => {
            channel_router.remove(channel_id).await;
            let _ = transport.send_message(&Message::Channel(ChannelMessage::Close { channel_id })).await;
            return Err(QsshError::Protocol("data on an agent channel before its accept".into()));
        }
        Ok(None) => return Err(QsshError::Connection("the client refused the agent channel".into())),
        Err(_) => {
            channel_router.remove(channel_id).await;
            let _ = transport.send_message(&Message::Channel(ChannelMessage::Close { channel_id })).await;
            return Err(QsshError::Protocol("the client did not answer for the agent channel".into()));
        }
    }
    crate::port_forward::bridge(stream, transport, channel_id, data_rx, channel_router).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_connections_of_one_account_have_two_keys() {
        let a = connection_key("alice");
        let b = connection_key("alice");
        assert_ne!(a, b);
        assert!(a.starts_with("alice#") && b.starts_with("alice#"));
        // And a table keyed by them keeps both, and loses one at a time.
        let mut table: HashMap<String, u8> = HashMap::new();
        table.insert(a.clone(), 1);
        table.insert(b.clone(), 2);
        assert_eq!(table.len(), 2);
        table.remove(&a);
        assert_eq!(table.get(&b), Some(&2));
    }

    #[tokio::test]
    async fn a_connection_whose_task_panics_leaves_the_table() {
        let table: Arc<Mutex<HashMap<String, u8>>> = Arc::new(Mutex::new(HashMap::new()));
        let key = connection_key("alice");
        table.lock().await.insert(key.clone(), 1);
        let (in_task, key_in_task) = (table.clone(), key.clone());
        let served = tokio::spawn(async move {
            let _registered = Registered { connections: in_task, key: key_in_task };
            panic!("something went wrong while this connection was served");
        });
        assert!(served.await.unwrap_err().is_panic());
        assert!(table.lock().await.is_empty(), "the entry stayed, and counts against max_connections");

        // And when the table is held at that moment: as soon as it is free.
        table.lock().await.insert(key.clone(), 1);
        let held = table.lock().await;
        drop(Registered { connections: table.clone(), key });
        drop(held);
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(table.lock().await.is_empty());
    }

    #[test]
    fn a_commands_text_is_not_in_what_is_logged_of_it() {
        let secret = "curl -H 'Authorization: Bearer s3cr3t-t0ken' https://example.invalid/";
        let described = describe_command(secret);
        assert!(!described.contains("s3cr3t") && !described.contains("curl"), "{described}");
        assert!(described.contains(&format!("{} bytes", secret.len())));
        // The same command gives the same fingerprint, another a different one.
        assert_eq!(described, describe_command(secret));
        assert_ne!(described, describe_command(&secret.replace("s3cr3t", "s3cr3T")));
    }

    #[test]
    fn a_remote_forward_listens_on_the_servers_own_machine() {
        let no = GatewayPorts::No;
        assert_eq!(remote_forward_bind("", 9090, no), ("127.0.0.1:9090".to_string(), false));
        assert_eq!(remote_forward_bind("localhost", 9090, no), ("127.0.0.1:9090".to_string(), false));
        assert_eq!(remote_forward_bind("127.0.0.1", 0, no), ("127.0.0.1:0".to_string(), false));
        assert_eq!(remote_forward_bind("::1", 9090, no), ("[::1]:9090".to_string(), false));
        assert_eq!(remote_forward_bind("[::1]", 9090, no), ("[::1]:9090".to_string(), false));
        // Anything wider is narrowed, and said to be.
        assert_eq!(remote_forward_bind("0.0.0.0", 9090, no), ("127.0.0.1:9090".to_string(), true));
        assert_eq!(remote_forward_bind("*", 9090, no), ("127.0.0.1:9090".to_string(), true));
        assert_eq!(remote_forward_bind("192.168.1.44", 9090, no), ("127.0.0.1:9090".to_string(), true));
        assert_eq!(remote_forward_bind("::", 9090, no), ("127.0.0.1:9090".to_string(), true));
        assert_eq!(remote_forward_bind("some.name", 9090, no), ("127.0.0.1:9090".to_string(), true));
    }

    #[test]
    fn a_remote_forward_is_wider_only_by_the_servers_setting() {
        // Unless said otherwise the setting is the narrow one.
        assert_eq!(GatewayPorts::default(), GatewayPorts::No);
        assert_eq!(QsshServerConfig::new("127.0.0.1:0").unwrap().gateway_ports, GatewayPorts::No);
        assert_eq!("ClientSpecified".parse(), Ok(GatewayPorts::ClientSpecified));
        assert_eq!("yes".parse(), Ok(GatewayPorts::Yes));
        assert!("maybe".parse::<GatewayPorts>().is_err());

        // Yes: every address, whatever was asked.
        let yes = GatewayPorts::Yes;
        assert_eq!(remote_forward_bind("", 9090, yes), ("0.0.0.0:9090".to_string(), false));
        assert_eq!(remote_forward_bind("127.0.0.1", 9090, yes), ("0.0.0.0:9090".to_string(), false));

        // ClientSpecified: what the client asked, and its own machine when
        // it asked for nothing wider.
        let asked = GatewayPorts::ClientSpecified;
        assert_eq!(remote_forward_bind("", 9090, asked), ("127.0.0.1:9090".to_string(), false));
        assert_eq!(remote_forward_bind("localhost", 9090, asked), ("127.0.0.1:9090".to_string(), false));
        assert_eq!(remote_forward_bind("::1", 9090, asked), ("[::1]:9090".to_string(), false));
        assert_eq!(remote_forward_bind("0.0.0.0", 9090, asked), ("0.0.0.0:9090".to_string(), false));
        assert_eq!(remote_forward_bind("*", 9090, asked), ("0.0.0.0:9090".to_string(), false));
        assert_eq!(remote_forward_bind("::", 9090, asked), ("[::]:9090".to_string(), false));
        assert_eq!(remote_forward_bind("192.168.1.44", 9090, asked), ("192.168.1.44:9090".to_string(), false));
        // A name is not looked up.
        assert_eq!(remote_forward_bind("some.name", 9090, asked), ("127.0.0.1:9090".to_string(), true));
    }

    #[tokio::test]
    async fn test_server_config() {
        let config = QsshServerConfig::new("127.0.0.1:22222").expect("Failed to create server config");
        assert_eq!(config.listen_addr, "127.0.0.1:22222");
        assert_eq!(config.max_connections, 100);
    }

    #[test]
    fn connections_that_log_in_are_counted_by_address_and_ipv6_by_its_64() {
        use std::net::IpAddr;
        let of = |text: &str| startup_source(text.parse::<IpAddr>().unwrap()).to_string();
        assert_eq!(of("192.0.2.7"), "192.0.2.7");
        assert_eq!(of("::ffff:192.0.2.7"), "192.0.2.7");
        assert_eq!(of("2001:db8:1:2:3:4:5:6"), "2001:db8:1:2::");
        assert_eq!(of("2001:db8:1:2::9"), "2001:db8:1:2::");
        assert_ne!(of("2001:db8:1:3::9"), of("2001:db8:1:2::9"));

        // A place is counted while its `Startup` lives, and no longer.
        let per_source = Arc::new(std::sync::Mutex::new(HashMap::new()));
        let places = Arc::new(tokio::sync::Semaphore::new(4));
        let source: IpAddr = "192.0.2.7".parse().unwrap();
        let take = || {
            *per_source.lock().unwrap().entry(source).or_insert(0) += 1;
            Startup {
                _place: places.clone().try_acquire_owned().unwrap(),
                source,
                per_source: per_source.clone(),
            }
        };
        let (first, second) = (take(), take());
        assert_eq!(per_source.lock().unwrap().get(&source), Some(&2));
        drop(first);
        assert_eq!(per_source.lock().unwrap().get(&source), Some(&1));
        drop(second);
        assert!(per_source.lock().unwrap().is_empty());
        assert_eq!(places.available_permits(), 4);
    }
}
