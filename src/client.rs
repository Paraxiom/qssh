//! QSSH client implementation

use crate::{
    Result, QsshError, QsshConfig, PortForward,
    transport::{Transport, Message, ChannelMessage, ChannelType, ChannelManager},
    handshake::ClientHandshake,
    vault::QuantumVault,
    x11::{X11Forwarder, setup_x11_forwarding},
    port_forward::{RemoteForwardRegistry, ForwardedChannelRouter, handle_forwarded_channel},
};
use tokio::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;
use socket2::{Socket, TcpKeepalive};

/// TCP keepalive parameters applied to every forward-tunnel socket.
///
/// Default Linux `tcp_keepalive_time` is 7200 s; without `SO_KEEPALIVE`
/// the kernel doesn't even probe. With these values the kernel detects a
/// silently half-open path within ≈60 s and surfaces the error to
/// `receive_message().await`, which lets `qssh-node`'s outer reconnect
/// loop actually run (issue #1).
const KEEPALIVE_IDLE_SECS: u64 = 30;
const KEEPALIVE_INTERVAL_SECS: u64 = 10;
const KEEPALIVE_RETRIES: u32 = 3;

/// Configure TCP keepalive on a freshly-connected tokio `TcpStream`.
///
/// Round-trips through `socket2` because tokio's `TcpStream` doesn't
/// expose `set_tcp_keepalive` directly. Returns the same socket as a
/// tokio stream — the conversion preserves the connection.
fn apply_tcp_keepalive(stream: TcpStream) -> Result<TcpStream> {
    let std_stream = stream.into_std()
        .map_err(|e| QsshError::Connection(format!("into_std failed: {}", e)))?;
    std_stream.set_nonblocking(true)
        .map_err(|e| QsshError::Connection(format!("set_nonblocking failed: {}", e)))?;
    let sock = Socket::from(std_stream);
    let ka = TcpKeepalive::new()
        .with_time(Duration::from_secs(KEEPALIVE_IDLE_SECS))
        .with_interval(Duration::from_secs(KEEPALIVE_INTERVAL_SECS))
        .with_retries(KEEPALIVE_RETRIES);
    sock.set_tcp_keepalive(&ka)
        .map_err(|e| QsshError::Connection(format!("set_tcp_keepalive failed: {}", e)))?;
    let std_stream: std::net::TcpStream = sock.into();
    TcpStream::from_std(std_stream)
        .map_err(|e| QsshError::Connection(format!("from_std failed: {}", e)))
}

/// Configuration for automatic reconnection with exponential backoff
#[derive(Debug, Clone)]
pub struct ReconnectConfig {
    /// Maximum number of reconnection attempts (0 = infinite)
    pub max_attempts: u32,
    /// Initial delay between attempts
    pub initial_delay: Duration,
    /// Maximum delay between attempts
    pub max_delay: Duration,
    /// Backoff multiplier
    pub multiplier: f64,
}

impl Default for ReconnectConfig {
    fn default() -> Self {
        Self {
            max_attempts: 10,
            initial_delay: Duration::from_millis(500),
            max_delay: Duration::from_secs(30),
            multiplier: 2.0,
        }
    }
}

impl ReconnectConfig {
    /// Create a persistent config (infinite retries)
    pub fn persistent() -> Self {
        Self {
            max_attempts: 0,
            ..Default::default()
        }
    }
}

/// Events from the exec reader task, delivered via mpsc channel.
/// Separates transport reading from exec logic to avoid the
/// message-stealing race with port forwarding channels.
enum ExecEvent {
    Accepted,
    Data(Vec<u8>),
    /// The command's error output.
    ErrData(Vec<u8>),
    ExitStatus(u32),
    Eof,
    Close,
    Error(String),
}

/// A buffer two writers can share: what `exec_with_status` collects a
/// command's two outputs into, in the order they arrive.
#[derive(Clone, Default)]
struct SharedBuffer(Arc<std::sync::Mutex<Vec<u8>>>);

impl SharedBuffer {
    fn take(&self) -> Vec<u8> {
        std::mem::take(&mut *self.0.lock().unwrap_or_else(|p| p.into_inner()))
    }
}

impl tokio::io::AsyncWrite for SharedBuffer {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        self.0.lock().unwrap_or_else(|p| p.into_inner()).extend_from_slice(buf);
        std::task::Poll::Ready(Ok(buf.len()))
    }
    fn poll_flush(self: std::pin::Pin<&mut Self>, _cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: std::pin::Pin<&mut Self>, _cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

/// QSSH client
pub struct QsshClient {
    config: QsshConfig,
    transport: Option<Transport>,
    channel_manager: Arc<ChannelManager>,
    vault: Option<Arc<QuantumVault>>,
    x11_forwarder: Option<X11Forwarder>,
    agent_forward_enabled: bool,
    remote_forward_registry: RemoteForwardRegistry,
    forwarded_channel_router: ForwardedChannelRouter,
    rekey_task: Option<tokio::task::JoinHandle<()>>,
}

impl QsshClient {
    /// Create new QSSH client
    pub fn new(config: QsshConfig) -> Self {
        Self {
            config,
            transport: None,
            channel_manager: Arc::new(ChannelManager::new()),
            vault: None,
            x11_forwarder: None,
            agent_forward_enabled: false,
            remote_forward_registry: RemoteForwardRegistry::new(),
            forwarded_channel_router: ForwardedChannelRouter::new(),
            rekey_task: None,
        }
    }

    /// Set the remote forward registry and channel router (called by bin/qssh after setting up remote forwards)
    pub fn set_remote_forward_state(&mut self, registry: RemoteForwardRegistry, router: ForwardedChannelRouter) {
        self.remote_forward_registry = registry;
        self.forwarded_channel_router = router;
    }

    /// Check if remote forwards are active
    pub fn has_remote_forwards(&self) -> bool {
        // Check if the registry has any mappings
        // We use a simple flag: if set_remote_forward_state was called with a non-empty registry
        // For now, check if the router was configured (non-default)
        true // Will be called only when -R args are present
    }

    /// Run a forwarding-only dispatch loop.
    /// Used after exec (-c) completes to keep the connection alive for -R forwards.
    /// Reads from transport and dispatches ForwardedTcpip channel opens and data.
    /// Runs until the transport closes or a signal is received.
    /// Serve the forwards as [`QsshClient::run_forward_loop`] does, until
    /// none of them carries a connection any more (at once, if none does).
    /// This is what follows a command when forwards were asked for with it:
    /// as with OpenSSH, the program then leaves, and does not stay for
    /// forwards nobody uses.
    pub async fn serve_forwards_while_in_use(&self) -> Result<()> {
        let idle = async {
            loop {
                if self.forwarded_channel_router.is_empty().await {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            }
        };
        tokio::select! {
            ended = self.run_forward_loop() => ended,
            _ = idle => Ok(()),
        }
    }

    pub async fn run_forward_loop(&self) -> Result<()> {
        let transport = self.transport.as_ref()
            .ok_or_else(|| QsshError::Protocol("Not connected".into()))?;

        log::info!("Entering forward dispatch loop (exec completed, -R active)");

        loop {
            match transport.receive_message::<Message>().await {
                Ok(Message::Channel(ChannelMessage::Open {
                    channel_id,
                    channel_type: ChannelType::ForwardedTcpip {
                        connected_host, connected_port,
                        originator_host, originator_port,
                    },
                    ..
                })) => {
                    log::info!("Forwarded channel {} open from {}:{} (originator {}:{})",
                        channel_id, connected_host, connected_port,
                        originator_host, originator_port);

                    let transport = transport.clone();
                    let registry = self.remote_forward_registry.clone();
                    let router = self.forwarded_channel_router.clone();

                    tokio::spawn(async move {
                        if let Err(e) = handle_forwarded_channel(
                            channel_id, connected_host, connected_port,
                            Arc::new(transport), registry, router,
                        ).await {
                            log::error!("Forwarded channel {} error: {}", channel_id, e);
                        }
                    });
                }
                // The server opens a channel to our agent.
                Ok(Message::Channel(ChannelMessage::Open {
                    channel_id,
                    channel_type: ChannelType::AgentForward,
                    ..
                })) => agent_channel_opened(channel_id, self.agent_forward_enabled, transport, &self.forwarded_channel_router),
                Ok(Message::Channel(ChannelMessage::Accept { channel_id, .. })) => {
                    // Route Accept to local-forward or forwarded channel handlers
                    self.forwarded_channel_router.route_data(channel_id, Vec::new()).await;
                }
                Ok(Message::Channel(ChannelMessage::Data { channel_id, data })) => {
                    if !self.forwarded_channel_router.route_data(channel_id, data).await {
                        log::debug!("No handler for channel {} data in forward loop", channel_id);
                    }
                }
                Ok(Message::Channel(ChannelMessage::Eof { channel_id })) => {
                    self.forwarded_channel_router.remove(channel_id).await;
                }
                Ok(Message::Channel(ChannelMessage::Close { channel_id })) => {
                    self.forwarded_channel_router.remove(channel_id).await;
                }
                Ok(Message::Disconnect(_)) => {
                    log::info!("Server disconnected during forward loop");
                    break;
                }
                Ok(_) => {}
                Err(e) => {
                    log::debug!("Forward loop transport error: {}", e);
                    break;
                }
            }
        }

        Ok(())
    }
    
    /// Initialize with quantum vault for enhanced security
    pub async fn with_vault(mut self, master_key: &[u8]) -> Result<Self> {
        let mut vault = QuantumVault::new();
        vault.init(master_key).await?;
        self.vault = Some(Arc::new(vault));
        Ok(self)
    }
    
    /// Connect to QSSH server
    pub async fn connect(&mut self) -> Result<()> {
        // Parse server address
        let addr = self.config.server.clone();

        // Connect TCP
        let stream = TcpStream::connect(&addr).await
            .map_err(|e| QsshError::Connection(format!("Failed to connect to {}: {}", addr, e)))?;

        // Enable TCP keepalive so kernel detects half-open paths (issue #1).
        // Failure here is non-fatal — log and continue with kernel defaults.
        let stream = match apply_tcp_keepalive(stream) {
            Ok(s) => { log::debug!("TCP keepalive enabled ({}s idle / {}s interval / {} retries)",
                KEEPALIVE_IDLE_SECS, KEEPALIVE_INTERVAL_SECS, KEEPALIVE_RETRIES); s }
            Err(e) => return Err(e),
        };

        log::info!("Connected to {}", addr);

        self.connect_with_stream(stream).await
    }

    /// Connect using a pre-established TCP stream (e.g., from ProxyJump).
    /// Performs the PQ handshake over the provided stream.
    pub async fn connect_via_stream(&mut self, stream: TcpStream) -> Result<()> {
        log::info!("Connecting via pre-established stream (ProxyJump)");
        self.connect_with_stream(stream).await
    }

    /// Internal: perform handshake and setup on a connected stream
    async fn connect_with_stream(&mut self, stream: TcpStream) -> Result<()> {
        // Perform handshake
        let handshake = ClientHandshake::new(&self.config, stream);
        let transport = handshake.perform().await?;

        log::info!("Handshake completed successfully");

        // Zeroize password from config now that auth is complete
        if let Some(ref mut pw) = self.config.password {
            use zeroize::Zeroize;
            pw.zeroize();
        }
        self.config.password = None;

        self.transport = Some(transport);

        // Set up port forwards
        for forward in &self.config.port_forwards {
            self.setup_port_forward(forward.clone()).await?;
        }

        // Start automatic rekey timer if key_rotation_interval > 0
        let interval_secs = self.config.key_rotation_interval;
        if interval_secs > 0 {
            if let Some(transport) = self.transport.clone() {
                let interval = Duration::from_secs(interval_secs);
                log::info!("Automatic rekey scheduled every {}s", interval_secs);
                let handle = tokio::spawn(async move {
                    loop {
                        tokio::time::sleep(interval).await;
                        log::info!("Rekey timer fired — initiating key rotation");
                        if let Err(e) = rekey_with_transport(&transport).await {
                            log::warn!("Automatic rekey failed: {} (will retry next interval)", e);
                        }
                    }
                });
                self.rekey_task = Some(handle);
            }
        }

        Ok(())
    }

    /// Connect with automatic retry using exponential backoff
    pub async fn connect_with_retry(&mut self, reconnect: &ReconnectConfig) -> Result<()> {
        let mut attempt = 0u32;
        let mut delay = reconnect.initial_delay;

        loop {
            attempt += 1;
            match self.connect().await {
                Ok(()) => return Ok(()),
                Err(e) => {
                    if reconnect.max_attempts > 0 && attempt >= reconnect.max_attempts {
                        log::error!("Connection failed after {} attempts: {}", attempt, e);
                        return Err(e);
                    }
                    log::warn!(
                        "Connection attempt {}{} failed: {}. Retrying in {:.1}s...",
                        attempt,
                        if reconnect.max_attempts > 0 { format!("/{}", reconnect.max_attempts) } else { String::new() },
                        e,
                        delay.as_secs_f64()
                    );
                    tokio::time::sleep(delay).await;
                    delay = Duration::from_secs_f64(
                        (delay.as_secs_f64() * reconnect.multiplier).min(reconnect.max_delay.as_secs_f64())
                    );
                }
            }
        }
    }

    /// Get a reference to the transport (for setting up remote forwards before shell)
    pub fn transport(&self) -> Option<&Transport> {
        self.transport.as_ref()
    }

    /// Enable X11 forwarding
    pub async fn enable_x11(&mut self, trusted: bool) -> Result<()> {
        if let Some(ref transport) = self.transport {
            let forwarder = setup_x11_forwarding(
                Arc::new(transport.clone()),
                true,
                trusted
            ).await?;

            if let Some(fwd) = forwarder {
                log::info!("X11 forwarding enabled: DISPLAY={}", fwd.get_display());
                self.x11_forwarder = Some(fwd);
            }
        }
        Ok(())
    }

    /// Enable agent forwarding.
    /// Sends an AgentForwardRequest to the server on the session channel.
    /// The server will create a Unix socket and set SSH_AUTH_SOCK in the
    /// shell environment. Agent requests from the remote side are forwarded
    /// back through the channel to the local agent (QSSH_AUTH_SOCK).
    pub async fn enable_agent_forwarding(&mut self) -> Result<()> {
        // Check that we have a local agent socket
        let auth_sock = std::env::var("QSSH_AUTH_SOCK").map_err(|_| {
            QsshError::Connection("QSSH_AUTH_SOCK not set — is qssh-agent running?".into())
        })?;

        if !std::path::Path::new(&auth_sock).exists() {
            return Err(QsshError::Connection(format!(
                "Agent socket not found: {}", auth_sock
            )));
        }

        let transport = self.transport.as_ref()
            .ok_or_else(|| QsshError::Protocol("Not connected".into()))?;

        // Use channel 0 (session channel) for the request
        let msg = Message::Channel(ChannelMessage::AgentForwardRequest {
            channel_id: 0,
        });
        transport.send_message(&msg).await?;

        log::info!("Agent forwarding requested (local socket: {})", auth_sock);
        self.agent_forward_enabled = true;
        Ok(())
    }

    /// Perform key rotation (rekey) on the active connection.
    ///
    /// Starts the three-phase in-band rekey (ML-KEM-1024, see
    /// `Transport::initiate_rekey`) and waits for it to complete. The task
    /// that owns the reader completes it; this method never reads from the
    /// transport itself.
    pub async fn rekey(&self) -> Result<()> {
        let transport = self.transport.as_ref()
            .ok_or_else(|| QsshError::Protocol("Not connected".into()))?;
        rekey_with_transport(transport).await
    }

    /// Open an interactive shell session on this process's terminal.
    pub async fn shell(&self) -> Result<()> {
        self.shell_with_status().await.map(|_| ())
    }

    /// The same, returning the remote shell's exit status (255 when the
    /// server sent none).
    pub async fn shell_with_status(&self) -> Result<u32> {
        let mut stdin = tokio::io::stdin();
        let mut stdout = tokio::io::stdout();
        let raw_terminal = atty::is(atty::Stream::Stdin);
        self.shell_with_io(&mut stdin, &mut stdout, raw_terminal).await
    }

    /// A shell session over the given input and output. `raw_terminal`:
    /// this process's terminal is put in raw mode for the session and its
    /// size changes are passed on (only meaningful when `stdin` is that
    /// terminal). Returns the remote shell's exit status.
    ///
    /// The session ends when the server ends it (the shell exited). The end
    /// of `stdin` is passed to the shell as an end of input; it does not
    /// end the session by itself, so what the shell still prints arrives.
    pub async fn shell_with_io(
        &self,
        stdin: &mut (dyn tokio::io::AsyncRead + Unpin + Send),
        stdout: &mut (dyn tokio::io::AsyncWrite + Unpin + Send),
        raw_terminal: bool,
    ) -> Result<u32> {
        let mut stderr = tokio::io::stderr();
        self.shell_with_streams(stdin, stdout, &mut stderr, raw_terminal).await
    }

    /// The same, with the place for what does not come from the terminal:
    /// the error output of a session that runs without one (a key that may
    /// not have a terminal), and the server's refusals (`qssh: ...`).
    pub async fn shell_with_streams(
        &self,
        stdin: &mut (dyn tokio::io::AsyncRead + Unpin + Send),
        stdout: &mut (dyn tokio::io::AsyncWrite + Unpin + Send),
        stderr: &mut (dyn tokio::io::AsyncWrite + Unpin + Send),
        raw_terminal: bool,
    ) -> Result<u32> {
        let transport = self.transport.as_ref()
            .ok_or_else(|| QsshError::Protocol("Not connected".into()))?;
        
        // Open shell channel
        let channel_id = self.channel_manager.open_channel(ChannelType::Session).await?;
        // What the server sends on this channel is given room back as it is
        // really written to our outputs (see `transport::flow`).
        transport.flow().give_back_by_hand(channel_id);
        
        let open_msg = Message::Channel(ChannelMessage::Open {
            channel_id,
            channel_type: ChannelType::Session,
            window_size: 1024 * 1024,
            max_packet_size: 32768,
        });
        
        transport.send_message(&open_msg).await?;
        
        // Wait for channel accept confirmation
        let router = self.forwarded_channel_router.clone();
        let start = std::time::Instant::now();
        loop {
            if start.elapsed() > std::time::Duration::from_secs(5) {
                return Err(QsshError::Protocol("Timeout waiting for channel accept".into()));
            }

            match transport.receive_message::<Message>().await {
                Ok(Message::Channel(ChannelMessage::Accept { channel_id: ch_id, .. })) if ch_id == channel_id => {
                    log::debug!("Channel {} accepted by server", channel_id);
                    break;
                }
                Ok(Message::Channel(ChannelMessage::Accept { channel_id: ch_id, .. })) => {
                    router.route_data(ch_id, Vec::new()).await;
                }
                Ok(Message::Channel(ChannelMessage::Data { channel_id: ch_id, data })) => {
                    router.route_data(ch_id, data).await;
                }
                Ok(Message::Channel(ChannelMessage::Eof { channel_id: ch_id })) => {
                    router.remove(ch_id).await;
                }
                Ok(Message::Channel(ChannelMessage::Close { channel_id: ch_id })) => {
                    router.remove(ch_id).await;
                }
                Ok(msg) => {
                    log::debug!("Received while waiting for accept: {:?}", msg);
                }
                Err(e) => {
                    return Err(e);
                }
            }
        }
        
        // Handle interactive shell
        self.handle_shell_session(channel_id, stdin, stdout, stderr, raw_terminal).await
    }
    
    /// Run a command with its three streams connected (protocol 0.4), and
    /// return its exit status (255 if the server sent none).
    ///
    /// - `stdin`: what the command reads. Its end is passed on as the end of
    ///   the command's input. `None`: the command has no input and sees the
    ///   end of it at once.
    /// - `stdout`, `stderr`: where the command's two outputs are written,
    ///   chunk by chunk, as they arrive. They are bytes, not text.
    ///
    /// There is no limit on how long the command runs or how much it reads
    /// or writes. A connection lost during the command is an error, not an
    /// exit status.
    ///
    /// Uses a dedicated reader task to avoid message-stealing race with
    /// port forwarding channels. The reader task dispatches forwarding
    /// messages to the router while feeding exec-channel events through
    /// an mpsc channel.
    pub async fn exec_stream(
        &self,
        command: &str,
        mut stdin: Option<&mut (dyn tokio::io::AsyncRead + Unpin + Send)>,
        stdout: &mut (dyn tokio::io::AsyncWrite + Unpin + Send),
        stderr: &mut (dyn tokio::io::AsyncWrite + Unpin + Send),
    ) -> Result<u32> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let transport = self.transport.as_ref()
            .ok_or_else(|| QsshError::Protocol("Not connected".into()))?;

        // Open exec channel
        let channel_id = self.channel_manager.open_channel(ChannelType::Session).await?;
        // What the command prints is given room back as it is really
        // written to our outputs (see `transport::flow`).
        transport.flow().give_back_by_hand(channel_id);

        let open_msg = Message::Channel(ChannelMessage::Open {
            channel_id,
            channel_type: ChannelType::Session,
            window_size: 1024 * 1024,
            max_packet_size: 32768,
        });

        transport.send_message(&open_msg).await?;

        // Spawn a dedicated reader task that owns the transport reader lock.
        // This eliminates the race where exec_with_status and run_forward_loop
        // compete for the same receive_message() Mutex.
        // No limit of its own: the channel's window bounds what can wait in
        // it, and the reader never waits to put something there.
        let (exec_tx, mut exec_rx) = tokio::sync::mpsc::unbounded_channel::<ExecEvent>();
        let transport_reader = transport.clone();
        let router = self.forwarded_channel_router.clone();
        let registry = self.remote_forward_registry.clone();
        let agent_asked_for = self.agent_forward_enabled;

        let reader_handle = tokio::spawn(async move {
            loop {
                match transport_reader.receive_message::<Message>().await {
                    // Exec channel events → send to exec_rx
                    Ok(Message::Channel(ChannelMessage::Accept { channel_id: ch_id, .. })) if ch_id == channel_id => {
                        let _ = exec_tx.send(ExecEvent::Accepted);
                    }
                    Ok(Message::Channel(ChannelMessage::Data { channel_id: ch_id, data })) if ch_id == channel_id => {
                        let _ = exec_tx.send(ExecEvent::Data(data));
                    }
                    Ok(Message::Channel(ChannelMessage::ExtendedData { channel_id: ch_id, data })) if ch_id == channel_id => {
                        let _ = exec_tx.send(ExecEvent::ErrData(data));
                    }
                    Ok(Message::Channel(ChannelMessage::ExitStatus { channel_id: ch_id, exit_code: code })) if ch_id == channel_id => {
                        let _ = exec_tx.send(ExecEvent::ExitStatus(code));
                    }
                    Ok(Message::Channel(ChannelMessage::Eof { channel_id: ch_id })) if ch_id == channel_id => {
                        let _ = exec_tx.send(ExecEvent::Eof);
                    }
                    Ok(Message::Channel(ChannelMessage::Close { channel_id: ch_id })) if ch_id == channel_id => {
                        let _ = exec_tx.send(ExecEvent::Close);
                    }

                    // Forwarded channel open → spawn handler (no message stealing)
                    Ok(Message::Channel(ChannelMessage::Open {
                        channel_id: ch_id,
                        channel_type: ChannelType::ForwardedTcpip {
                            connected_host, connected_port, ..
                        },
                        ..
                    })) => {
                        log::info!("Forwarded channel {} open for {}:{} (during exec)",
                            ch_id, connected_host, connected_port);
                        let t = transport_reader.clone();
                        let reg = registry.clone();
                        let rtr = router.clone();
                        tokio::spawn(async move {
                            if let Err(e) = handle_forwarded_channel(
                                ch_id, connected_host, connected_port,
                                Arc::new(t), reg, rtr,
                            ).await {
                                log::error!("Forwarded channel {} error: {}", ch_id, e);
                            }
                        });
                    }

                    // The server opens a channel to our agent.
                    Ok(Message::Channel(ChannelMessage::Open {
                        channel_id: ch_id,
                        channel_type: ChannelType::AgentForward,
                        ..
                    })) => agent_channel_opened(ch_id, agent_asked_for, &transport_reader, &router),

                    // Other channel messages → route to forwarded channel handlers
                    Ok(Message::Channel(ChannelMessage::Accept { channel_id: ch_id, .. })) => {
                        router.route_data(ch_id, Vec::new()).await;
                    }
                    Ok(Message::Channel(ChannelMessage::Data { channel_id: ch_id, data })) => {
                        router.route_data(ch_id, data).await;
                    }
                    Ok(Message::Channel(ChannelMessage::Eof { channel_id: ch_id })) => {
                        router.remove(ch_id).await;
                    }
                    Ok(Message::Channel(ChannelMessage::Close { channel_id: ch_id })) => {
                        router.remove(ch_id).await;
                    }

                    Ok(Message::Disconnect(_)) => {
                        let _ = exec_tx.send(ExecEvent::Error("Server disconnected".into()));
                        break;
                    }
                    Ok(_) => {} // Ignore other messages (keepalive, rekey acks, etc.)
                    Err(e) => {
                        let _ = exec_tx.send(ExecEvent::Error(format!("{}", e)));
                        break;
                    }
                }
            }
        });

        // Wait for channel accept via the mpsc channel (no direct transport read)
        let accept_timeout = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            async {
                while let Some(event) = exec_rx.recv().await {
                    match event {
                        ExecEvent::Accepted => return Ok(()),
                        ExecEvent::Error(e) => return Err(QsshError::Protocol(e)),
                        _ => {} // Ignore data that arrives before accept
                    }
                }
                Err(QsshError::Protocol("Reader task exited before accept".into()))
            },
        ).await;

        match accept_timeout {
            Ok(Ok(())) => {} // Channel accepted
            Ok(Err(e)) => {
                reader_handle.abort();
                return Err(e);
            }
            Err(_) => {
                reader_handle.abort();
                return Err(QsshError::Protocol("Timeout waiting for channel accept".into()));
            }
        }

        // Send exec request
        let exec_msg = Message::Channel(ChannelMessage::ExecRequest {
            channel_id,
            command: command.to_string(),
        });

        transport.send_message(&exec_msg).await?;

        // The command's input, its two outputs and its exit status, as they
        // come (the reader task does all the routing).
        let mut exit_code: u32 = 255;
        let mut failure: Option<QsshError> = None;

        // Our input to the command, to its end, then the end said (`Eof`).
        // It is one future kept across the loop below, beside the output:
        // when it waits for room on the channel, the output is still
        // written. (Sent from inside the loop, a command that echoes a
        // large input would stop both sides: we would wait for room to
        // send, the command for us to read.)
        let input = async {
            let mut buf = vec![0u8; 16 * 1024];
            if let Some(input) = stdin.as_mut() {
                loop {
                    match input.read(&mut buf).await {
                        Ok(n) if n > 0 => {
                            let msg = Message::Channel(ChannelMessage::Data {
                                channel_id,
                                data: buf[..n].to_vec(),
                            });
                            transport.send_message(&msg).await?;
                        }
                        // The end of our input (or a read error): the end
                        // of the command's input.
                        _ => break,
                    }
                }
            }
            // With no input to give this is said at once, so that a command
            // that reads its input sees the end of it.
            let _ = transport
                .send_message(&Message::Channel(ChannelMessage::Eof { channel_id }))
                .await;
            Ok::<(), QsshError>(())
        };
        tokio::pin!(input);
        let mut input_open = true;
        loop {
            tokio::select! {
                event = exec_rx.recv() => match event {
                    Some(ExecEvent::Data(data)) => {
                        if let Err(e) = stdout.write_all(&data).await {
                            failure = Some(e.into());
                            break;
                        }
                        let _ = stdout.flush().await;
                        transport.data_taken(channel_id, data.len()).await;
                    }
                    Some(ExecEvent::ErrData(data)) => {
                        if let Err(e) = stderr.write_all(&data).await {
                            failure = Some(e.into());
                            break;
                        }
                        let _ = stderr.flush().await;
                        transport.data_taken(channel_id, data.len()).await;
                    }
                    Some(ExecEvent::ExitStatus(code)) => exit_code = code,
                    Some(ExecEvent::Eof) | Some(ExecEvent::Close) | None => break,
                    Some(ExecEvent::Error(e)) => {
                        failure = Some(QsshError::Connection(format!(
                            "the connection was lost during the command: {}", e
                        )));
                        break;
                    }
                    Some(ExecEvent::Accepted) => {}
                },
                sent = &mut input, if input_open => {
                    input_open = false;
                    if let Err(e) = sent {
                        failure = Some(e);
                        break;
                    }
                },
            }
        }

        // Stop the reader task — run_forward_loop will start its own reader
        reader_handle.abort();

        // Close channel
        let close_msg = Message::Channel(ChannelMessage::Close { channel_id });
        let _ = transport.send_message(&close_msg).await;

        match failure {
            Some(e) => Err(e),
            None => Ok(exit_code),
        }
    }

    /// Execute a command and return (output, exit_code): its standard and
    /// error output together, as text. For bytes, for input, or to keep
    /// the two outputs apart, use [`QsshClient::exec_stream`].
    pub async fn exec_with_status(&self, command: &str) -> Result<(String, u32)> {
        let collected = SharedBuffer::default();
        let (mut out, mut err) = (collected.clone(), collected.clone());
        let exit_code = self.exec_stream(command, None, &mut out, &mut err).await?;
        let bytes = collected.take();
        Ok((String::from_utf8_lossy(&bytes).into_owned(), exit_code))
    }

    /// Execute a command (returns output only, for backward compatibility)
    pub async fn exec(&self, command: &str) -> Result<String> {
        let (output, _exit_code) = self.exec_with_status(command).await?;
        Ok(output)
    }
    
    /// Close the connection
    pub async fn disconnect(&mut self) -> Result<()> {
        // Cancel rekey timer
        if let Some(task) = self.rekey_task.take() {
            task.abort();
        }

        if let Some(transport) = &self.transport {
            let disconnect_msg = Message::Disconnect(crate::transport::DisconnectMessage {
                reason_code: crate::transport::protocol::disconnect_reasons::BY_APPLICATION,
                description: "Client disconnecting".into(),
            });

            transport.send_message(&disconnect_msg).await?;
            transport.close().await?;
        }

        self.transport = None;
        Ok(())
    }
    
    /// Start background transport handler
    #[allow(dead_code)]
    fn start_transport_handler(&self) -> Result<()> {
        let transport = self.transport.as_ref()
            .ok_or_else(|| QsshError::Protocol("Transport not available".into()))?
            .clone();
        let channel_manager = self.channel_manager.clone();
        
        tokio::spawn(async move {
            loop {
                match transport.receive_message::<Message>().await {
                    Ok(msg) => {
                        if let Err(e) = handle_message(msg, &channel_manager).await {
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
        });

        Ok(())
    }
    
    /// Set up port forwarding
    async fn setup_port_forward(&self, forward: PortForward) -> Result<()> {
        let channel_manager = self.channel_manager.clone();
        
        tokio::spawn(async move {
            let mut port_forward = crate::transport::channel::PortForward::new(
                forward.local_port,
                forward.remote_host,
                forward.remote_port,
            );
            
            if let Err(e) = port_forward.start(channel_manager).await {
                log::error!("Port forward failed: {}", e);
            }
        });
        
        Ok(())
    }
    
    /// Handle interactive shell session
    async fn handle_shell_session(
        &self,
        channel_id: u32,
        stdin: &mut (dyn tokio::io::AsyncRead + Unpin + Send),
        stdout: &mut (dyn tokio::io::AsyncWrite + Unpin + Send),
        stderr: &mut (dyn tokio::io::AsyncWrite + Unpin + Send),
        raw_terminal: bool,
    ) -> Result<u32> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        /// What the task that reads the connection hands to the session.
        enum FromServer {
            Output(Vec<u8>),
            ErrorOutput(Vec<u8>),
            /// The server refused a request: (what, why).
            Refused(String, String),
        }

        let transport = self.transport.as_ref()
            .ok_or_else(|| QsshError::Protocol("Transport not available".into()))?
            .clone();

        log::info!("Shell session started (channel {})", channel_id);

        // Request PTY allocation from server with actual terminal dimensions
        let term = std::env::var("TERM").unwrap_or_else(|_| "xterm-256color".to_string());
        let (cols, rows) = terminal_size().unwrap_or((80, 24));
        let pty_req = Message::Channel(ChannelMessage::PtyRequest {
            channel_id,
            term: term.clone(),
            width_chars: cols as u32,
            height_chars: rows as u32,
            width_pixels: 0,
            height_pixels: 0,
            modes: vec![], // Terminal modes
        });
        transport.send_message(&pty_req).await?;

        // Request shell
        let shell_req = Message::Channel(ChannelMessage::ShellRequest { channel_id });
        transport.send_message(&shell_req).await?;

        // Wait a moment for shell to be ready
        tokio::time::sleep(tokio::time::Duration::from_millis(200)).await;

        // Save current terminal settings and set raw mode (only on a terminal)
        let mut term_settings = if raw_terminal {
            match termios::Termios::from_fd(0) {
                Ok(settings) => {
                    let mut raw = settings;
                    termios::cfmakeraw(&mut raw);
                    match termios::tcsetattr(0, termios::TCSANOW, &raw) {
                        Ok(_) => Some(settings),
                        Err(e) => {
                            log::warn!("Could not set raw mode: {}", e);
                            None
                        }
                    }
                }
                Err(e) => {
                    log::warn!("Could not get terminal settings: {}", e);
                    None
                }
            }
        } else {
            None
        };

        let mut buffer = vec![0u8; 1024];

        // Clone transport for reading in separate task
        let transport_read = transport.clone();
        let transport_write = transport.clone();

        // Clone remote forward state for the read task
        let registry = self.remote_forward_registry.clone();
        let router = self.forwarded_channel_router.clone();

        // The remote shell's exit status, when the server sends it.
        let exit_status = Arc::new(std::sync::atomic::AtomicU32::new(255));
        let exit_seen = exit_status.clone();

        let agent_asked_for = self.agent_forward_enabled;

        // Spawn task to handle incoming messages from server
        // No limit of its own: the channel's window bounds what can wait in
        // it, and the reader never waits to put something there.
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<FromServer>();
        let read_task = tokio::spawn(async move {
            loop {
                match transport_read.receive_message::<Message>().await {
                    Ok(Message::Channel(ChannelMessage::ExitStatus { channel_id: ch_id, exit_code })) if ch_id == channel_id => {
                        exit_seen.store(exit_code, std::sync::atomic::Ordering::SeqCst);
                    }
                    Ok(Message::Channel(ChannelMessage::Data { channel_id: ch_id, data })) if ch_id == channel_id => {
                        // Filter out single null bytes (success indicators)
                        if data.len() == 1 && data[0] == 0 {
                            transport_read.data_dropped(channel_id, 1);
                            continue;
                        }
                        log::trace!("shell: {} bytes from the server", data.len());
                        if tx.send(FromServer::Output(data)).is_err() {
                            break;
                        }
                    }
                    // A session without a terminal has its error output apart.
                    Ok(Message::Channel(ChannelMessage::ExtendedData { channel_id: ch_id, data })) if ch_id == channel_id => {
                        if tx.send(FromServer::ErrorOutput(data)).is_err() {
                            break;
                        }
                    }
                    Ok(Message::Channel(ChannelMessage::RequestFailure { channel_id: ch_id, request, reason })) if ch_id == channel_id => {
                        if tx.send(FromServer::Refused(request, reason)).is_err() {
                            break;
                        }
                    }
                    // Route data to active forwarded channels (remote -R forwards)
                    Ok(Message::Channel(ChannelMessage::Data { channel_id: ch_id, data })) => {
                        if !router.route_data(ch_id, data).await {
                            log::debug!("No handler for channel {} data, ignoring", ch_id);
                        }
                    }
                    // Handle incoming ForwardedTcpip channel opens (server asking us to accept a remote-forwarded connection)
                    Ok(Message::Channel(ChannelMessage::Open {
                        channel_id: ch_id,
                        channel_type: ChannelType::ForwardedTcpip { connected_host, connected_port, .. },
                        ..
                    })) => {
                        log::info!("Server opened ForwardedTcpip channel {} for {}:{}",
                            ch_id, connected_host, connected_port);
                        let transport_fwd = transport_read.clone();
                        let registry_fwd = registry.clone();
                        let router_fwd = router.clone();
                        tokio::spawn(async move {
                            if let Err(e) = handle_forwarded_channel(
                                ch_id,
                                connected_host.clone(),
                                connected_port,
                                Arc::new(transport_fwd),
                                registry_fwd,
                                router_fwd,
                            ).await {
                                log::error!("Forwarded channel {} error: {}", ch_id, e);
                            }
                        });
                    }
                    // The server opens a channel to our agent.
                    Ok(Message::Channel(ChannelMessage::Open {
                        channel_id: ch_id,
                        channel_type: ChannelType::AgentForward,
                        ..
                    })) => agent_channel_opened(ch_id, agent_asked_for, &transport_read, &router),
                    // Route Accept to forwarded/local-forward channel handlers
                    Ok(Message::Channel(ChannelMessage::Accept { channel_id: ch_id, .. })) if ch_id != channel_id => {
                        log::debug!("Routing Accept for channel {} via router", ch_id);
                        router.route_data(ch_id, Vec::new()).await;
                    }
                    // Handle channel close for forwarded channels
                    Ok(Message::Channel(ChannelMessage::Close { channel_id: ch_id })) if ch_id == channel_id => {
                        log::info!("Server closed channel {}", ch_id);
                        break;
                    }
                    Ok(Message::Channel(ChannelMessage::Close { channel_id: ch_id })) => {
                        log::debug!("Channel {} closed", ch_id);
                        router.remove(ch_id).await;
                    }
                    Ok(Message::Channel(ChannelMessage::Eof { channel_id: ch_id })) if ch_id == channel_id => {
                        log::info!("Received EOF for channel {}", ch_id);
                        break;
                    }
                    Ok(Message::Channel(ChannelMessage::Eof { channel_id: ch_id })) => {
                        log::debug!("Channel {} EOF", ch_id);
                        router.remove(ch_id).await;
                    }
                    Ok(msg) => {
                        log::debug!("Received other message: {:?}", msg);
                    }
                    Err(e) => {
                        log::error!("Transport receive error: {}", e);
                        break;
                    }
                }
            }
        });
        
        // Terminal size changes, on a terminal only.
        let mut sigwinch = if raw_terminal {
            Some(tokio::signal::unix::signal(
                tokio::signal::unix::SignalKind::window_change()
            ).map_err(QsshError::Io)?)
        } else {
            None
        };

        // Our input to the shell, to its end. One future kept across the
        // loop below, beside the output: when it waits for room on the
        // channel, what the shell prints is still shown.
        //
        // The end of our input is not the end of the session: the server
        // is told our input ended and what arrives is shown until the
        // server ends the session. On a terminal the server passes it on
        // as Ctrl-D; without one it closes the input of what runs.
        let input = async {
            loop {
                match stdin.read(&mut buffer).await {
                    Ok(0) => {
                        let end = Message::Channel(ChannelMessage::Eof { channel_id });
                        return transport_write.send_message(&end).await;
                    }
                    Ok(n) => {
                        let data_msg = Message::Channel(ChannelMessage::Data {
                            channel_id,
                            data: buffer[..n].to_vec(),
                        });
                        transport_write.send_message(&data_msg).await?;
                    }
                    Err(e) => {
                        log::error!("Stdin error: {}", e);
                        return Err(e.into());
                    }
                }
            }
        };
        tokio::pin!(input);
        let mut stdin_open = true;
        let result: Result<()> = loop {
            tokio::select! {
                // Our input, to the shell.
                sent = &mut input, if stdin_open => {
                    stdin_open = false;
                    if let Err(e) = sent {
                        break Err(e);
                    }
                }

                // What the shell prints, to our output.
                received = rx.recv() => {
                    match received {
                        Some(FromServer::Output(data)) => {
                            if let Err(e) = stdout.write_all(&data).await {
                                break Err(e.into());
                            }
                            if let Err(e) = stdout.flush().await {
                                break Err(e.into());
                            }
                            transport_write.data_taken(channel_id, data.len()).await;
                        }
                        Some(FromServer::ErrorOutput(data)) => {
                            let _ = stderr.write_all(&data).await;
                            let _ = stderr.flush().await;
                            transport_write.data_taken(channel_id, data.len()).await;
                        }
                        Some(FromServer::Refused(request, reason)) => {
                            // No terminal on the other side: ours goes back
                            // to its ordinary mode, where it echoes, edits
                            // the line, and Ctrl-D ends the input.
                            if request == "pty" {
                                if let Some(settings) = term_settings.take() {
                                    let _ = termios::tcsetattr(0, termios::TCSANOW, &settings);
                                }
                            }
                            let _ = stderr.write_all(format!("qssh: the server refused: {}\n", reason).as_bytes()).await;
                            let _ = stderr.flush().await;
                        }
                        // The server ended the session: the shell exited,
                        // or the connection closed. Leave now, whatever the
                        // keyboard is doing. (Until 0.6.0 this case was not
                        // handled and the client waited for a key.)
                        None => break Ok(()),
                    }
                }

                // Handle terminal resize (SIGWINCH)
                _ = async {
                    match sigwinch.as_mut() {
                        Some(signal) => { signal.recv().await; }
                        None => std::future::pending::<()>().await,
                    }
                } => {
                    if let Some((cols, rows)) = terminal_size() {
                        let resize_msg = Message::Channel(ChannelMessage::WindowChange {
                            channel_id,
                            width_chars: cols as u32,
                            height_chars: rows as u32,
                            width_pixels: 0,
                            height_pixels: 0,
                        });
                        let _ = transport_write.send_message(&resize_msg).await;
                    }
                }
            }
        };

        // Abort the read task
        read_task.abort();
        
        // Restore terminal settings (if we changed them)
        if let Some(settings) = term_settings {
            termios::tcsetattr(0, termios::TCSANOW, &settings)
                .map_err(|e| QsshError::Io(std::io::Error::other(e)))?;
        }
        
        // Close channel
        let close_msg = Message::Channel(ChannelMessage::Close { channel_id });
        let _ = transport.send_message(&close_msg).await;

        result.map(|()| exit_status.load(std::sync::atomic::Ordering::SeqCst))
    }
}

/// Handle incoming messages
#[allow(dead_code)]
async fn handle_message(msg: Message, channel_manager: &ChannelManager) -> Result<()> {
    match msg {
        Message::Channel(channel_msg) => {
            channel_manager.handle_message(channel_msg).await?;
        }
        Message::Disconnect(d) => {
            log::info!("Server disconnected: {}", d.description);
            return Err(QsshError::Connection("Server disconnected".into()));
        }
        Message::Ping(nonce) => {
            // Send pong (would need transport reference)
            log::debug!("Received ping: {}", nonce);
        }
        _ => {
            log::debug!("Unhandled message type");
        }
    }
    Ok(())
}

/// Perform rekey on a transport (standalone, for use from spawned timer task).
/// Sends `RekeyInit` and waits for the reader-owning task to complete the
/// exchange; times out after 30 s without touching the reader.
async fn rekey_with_transport(transport: &Transport) -> Result<()> {
    let done = transport.initiate_rekey().await?;
    match tokio::time::timeout(Duration::from_secs(30), done).await {
        Ok(Ok(())) => {
            log::info!("Rekey complete: new session keys active in both directions");
            Ok(())
        }
        Ok(Err(_)) => Err(QsshError::Protocol("Rekey aborted: transport closed".into())),
        Err(_) => Err(QsshError::Protocol("Rekey response timed out".into())),
    }
}

/// Get terminal size (cols, rows) via ioctl
fn terminal_size() -> Option<(u16, u16)> {
    unsafe {
        let mut ws: libc::winsize = std::mem::zeroed();
        if libc::ioctl(0, libc::TIOCGWINSZ, &mut ws) == 0 && ws.ws_col > 0 && ws.ws_row > 0 {
            Some((ws.ws_col, ws.ws_row))
        } else {
            None
        }
    }
}

/// Handle an incoming AgentForward channel from the server.
/// Connects to the local QSSH_AUTH_SOCK and bridges data bidirectionally.
async fn handle_agent_forward_channel(
    channel_id: u32,
    transport: Arc<Transport>,
    router: ForwardedChannelRouter,
) -> Result<()> {
    use tokio::net::UnixStream;

    // Whatever goes wrong before the channel is carried, the server is told
    // (`Close`): it must not wait for an accept that will not come.
    let refuse = |transport: Arc<Transport>| async move {
        let _ = transport.send_message(&Message::Channel(ChannelMessage::Close { channel_id })).await;
    };

    let Ok(auth_sock) = std::env::var("QSSH_AUTH_SOCK") else {
        refuse(transport.clone()).await;
        return Err(QsshError::Connection("QSSH_AUTH_SOCK not set".into()));
    };

    // Connect to the local agent first: the channel is accepted only if
    // there is an agent to carry it to.
    let agent_stream = match UnixStream::connect(&auth_sock).await {
        Ok(stream) => stream,
        Err(e) => {
            refuse(transport.clone()).await;
            return Err(QsshError::Connection(format!("Failed to connect to local agent: {}", e)));
        }
    };
    // What the far end sends goes to the user's own agent and to nobody
    // else's socket.
    if let Err(e) = crate::agent::check_agent_peer(&agent_stream, std::path::Path::new(&auth_sock)) {
        refuse(transport.clone()).await;
        return Err(e);
    }

    // Registered before the accept is sent: what the server sends right
    // after the accept must find its way.
    let (data_tx, data_rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
    transport.flow().give_back_by_hand(channel_id);
    router.register(channel_id, data_tx).await;

    let accept = Message::Channel(ChannelMessage::Accept {
        channel_id,
        sender_channel: channel_id,
        window_size: crate::transport::flow::CHANNEL_WINDOW,
        max_packet_size: 32768,
    });
    if let Err(e) = transport.send_message(&accept).await {
        router.remove(channel_id).await;
        return Err(e);
    }

    crate::port_forward::bridge(agent_stream, (*transport).clone(), channel_id, data_rx, router).await;
    log::debug!("Agent forward channel {} closed", channel_id);
    Ok(())
}

/// The server opens a channel to our agent. It is carried only if we asked
/// for agent forwarding on this connection (`qssh -A`); otherwise it is
/// refused. (Until 0.7.0 it was carried whether we had asked or not: any
/// server we logged in to could have our agent sign for it.)
fn agent_channel_opened(channel_id: u32, asked_for: bool, transport: &Transport, router: &ForwardedChannelRouter) {
    let transport = Arc::new(transport.clone());
    let router = router.clone();
    tokio::spawn(async move {
        if !asked_for {
            log::warn!(
                "The server tried to reach our agent (channel {}) and agent forwarding was not asked for: refused",
                channel_id
            );
            let _ = transport.send_message(&Message::Channel(ChannelMessage::Close { channel_id })).await;
            return;
        }
        log::info!("Server opened AgentForward channel {}", channel_id);
        if let Err(e) = handle_agent_forward_channel(channel_id, transport, router).await {
            log::error!("Agent forward channel {} error: {}", channel_id, e);
        }
    });
}

#[cfg(test)]
mod agent_channel_tests {
    use super::*;
    use crate::crypto::SymmetricCrypto;
    use tokio::net::{TcpListener, TcpStream};

    async fn pair() -> (Transport, Transport) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (accepted, connected) =
            tokio::join!(async { listener.accept().await.unwrap().0 }, TcpStream::connect(addr));
        let (cw, sw) = ([0x11u8; 32], [0x22u8; 32]);
        let key = |k: &[u8; 32]| SymmetricCrypto::from_shared_secret(k).unwrap();
        (
            Transport::new_bidirectional(connected.unwrap(), key(&cw), key(&sw)),
            Transport::new_bidirectional(accepted, key(&sw), key(&cw)),
        )
    }

    /// A server opens a channel to our agent on a connection where agent
    /// forwarding was not asked for: it is refused, and nothing is carried.
    /// Until 0.7.0 it was carried: any server we logged in to could have
    /// our agent sign for it.
    #[tokio::test]
    async fn a_server_does_not_reach_our_agent_unless_we_asked() {
        // An agent is there and would answer: the refusal must come from
        // not having been asked, not from having nothing to carry to.
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("agent.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let reached = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let seen = reached.clone();
        tokio::spawn(async move {
            if listener.accept().await.is_ok() {
                seen.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        });
        std::env::set_var("QSSH_AUTH_SOCK", &socket);

        let (ours, servers) = pair().await;
        let router = ForwardedChannelRouter::new();
        agent_channel_opened(77, false, &ours, &router);
        let answer = tokio::time::timeout(std::time::Duration::from_secs(5), servers.receive_message::<Message>())
            .await
            .expect("the server was told nothing")
            .unwrap();
        assert!(
            matches!(answer, Message::Channel(ChannelMessage::Close { channel_id: 77 })),
            "an agent channel nobody asked for was not refused: {:?}",
            answer
        );
        assert!(!router.has_channel(77).await, "the refused channel is still known");
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert!(!reached.load(std::sync::atomic::Ordering::SeqCst), "our agent was reached without being asked for");
        std::env::remove_var("QSSH_AUTH_SOCK");
    }
}
