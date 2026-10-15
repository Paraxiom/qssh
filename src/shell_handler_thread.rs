//! Shell handler using blocking threads for PTY I/O

use crate::{Result, QsshError, transport::{Transport, Message, ChannelMessage}};
use crate::port_forward::ForwardedChannelRouter;
use crate::pty_thread::PtyThread;
use tokio::process::Command;
use tokio::sync::mpsc;
use std::process::Stdio;
use std::os::unix::io::FromRawFd;

pub struct ShellSessionThread {
    channel_id: u32,
    process: Command,  // Changed from Child to Command
    transport: Transport,
    username: String,
    pty: PtyThread,
    /// Router for dispatching messages to forwarded channels (remote -R)
    channel_router: Option<ForwardedChannelRouter>,
    /// Sender for new forwarded channel open requests (server notifies handler)
    forwarded_channel_tx: Option<mpsc::Sender<ForwardedChannelOpen>>,
}

/// Represents an incoming ForwardedTcpip channel open from the remote forward listener
#[derive(Debug)]
pub struct ForwardedChannelOpen {
    pub channel_id: u32,
    pub connected_host: String,
    pub connected_port: u16,
    pub originator_host: String,
    pub originator_port: u16,
    pub window_size: u32,
    pub max_packet_size: u32,
}

impl ShellSessionThread {
    pub async fn new(
        channel_id: u32,
        transport: Transport,
        username: String,
        term: Option<String>,
        width: u16,
        height: u16,
    ) -> Result<Self> {
        log::info!("Spawning thread-based PTY shell for user {} on channel {}", username, channel_id);
        
        // The session runs as the logged-in account: its shell, home,
        // identity and groups, never the daemon's (CBOM finding 3).
        let account = crate::account::Account::lookup(&username)?;
        let identity = account.session_identity()?;

        // Create PTY
        let pty = PtyThread::new()?;
        pty.set_size(height, width)?;
        
        let slave_fd = pty.slave_fd();
        
        // Duplicate slave FD for each stdio stream
        let slave_stdin = unsafe { libc::dup(slave_fd) };
        let slave_stdout = unsafe { libc::dup(slave_fd) };
        let slave_stderr = unsafe { libc::dup(slave_fd) };
        
        let shell = account.shell.clone();

        log::info!(
            "Starting shell {} for user {} (uid {}) with home {}",
            shell.display(),
            username,
            account.uid,
            account.home.display()
        );

        // The terminal belongs to the account for the session.
        if identity == crate::account::SessionIdentity::SwitchFromRoot {
            if let Some(tty) = tty_name(slave_fd) {
                account.give(&tty)?;
                let _ = std::fs::set_permissions(
                    &tty,
                    std::os::unix::fs::PermissionsExt::from_mode(0o620),
                );
            }
        }

        // Spawn shell with PTY slave
        let mut cmd = Command::new(&shell);
        cmd.arg("-il")  // -i for interactive, -l for login shell
           .stdin(unsafe { Stdio::from_raw_fd(slave_stdin) })
           .stdout(unsafe { Stdio::from_raw_fd(slave_stdout) })
           .stderr(unsafe { Stdio::from_raw_fd(slave_stderr) })
           .kill_on_drop(true);

        // Set up process session (needs to run before privileges are dropped)
        unsafe {
            cmd.pre_exec(move || {
                // Create a new session
                if libc::setsid() == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                
                // Make the slave PTY our controlling terminal
                if libc::ioctl(slave_fd, libc::TIOCSCTTY as libc::c_ulong, 0) == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                
                Ok(())
            });
        }

        // Identity, groups, environment (USER, LOGNAME, HOME, SHELL, and a
        // fresh PATH when switching from root) and working directory.
        account.prepare_command(&mut cmd)?;
        cmd.env("TERM", term.unwrap_or_else(|| "xterm-256color".to_string()));
        
        // Don't spawn yet - save the command for run()
        // This ensures the shell starts AFTER the PTY threads are ready

        Ok(Self {
            channel_id,
            process: cmd, // Store Command instead of Child
            transport,
            username,
            pty,
            channel_router: None,
            forwarded_channel_tx: None,
        })
    }
    
    /// Set an extra environment variable on the shell process (before run())
    pub fn set_env(&mut self, key: &str, value: &str) {
        self.process.env(key, value);
    }

    /// Set the channel router for dispatching forwarded channel data
    pub fn set_channel_router(
        &mut self,
        router: ForwardedChannelRouter,
        forwarded_tx: mpsc::Sender<ForwardedChannelOpen>,
    ) {
        self.channel_router = Some(router);
        self.forwarded_channel_tx = Some(forwarded_tx);
    }

    pub async fn run(mut self) -> Result<()> {
        log::info!("Starting shell session run() for channel {}", self.channel_id);
        let channel_id = self.channel_id;
        let transport = self.transport.clone();
        log::debug!("Shell handler has transport, starting operations");
        
        // Start the PTY I/O threads FIRST
        log::debug!("Starting PTY threads");
        let pty_master_fd = self.pty.master_fd();
        let (tx_to_pty, mut rx_from_pty, original_slave_fd) = self.pty.start_threads();
        
        // NOW spawn the shell process - after PTY threads are ready
        log::debug!("Spawning shell process");
        let mut process = self.process.spawn()
            .map_err(QsshError::Io)?;
        
        // Close the original slave FD since we duplicated it for the shell process
        unsafe { libc::close(original_slave_fd); }
        
        // Send welcome message
        let welcome = b"Welcome to QSSH!\r\n";
        log::debug!("Sending welcome message: {} bytes", welcome.len());
        let msg = Message::Channel(ChannelMessage::Data {
            channel_id,
            data: welcome.to_vec(),
        });
        transport.send_message(&msg).await?;
        
        // Give shell a moment to fully start
        tokio::time::sleep(tokio::time::Duration::from_millis(200)).await;
        
        // Spawn task to forward PTY output to client
        let transport_out = transport.clone();
        let output_task = tokio::spawn(async move {
            log::debug!("Starting PTY output forwarding task");
            while let Some(data) = rx_from_pty.recv().await {
                log::debug!("Forwarding {} bytes from PTY to client: {:?}", data.len(), 
                    String::from_utf8_lossy(&data[..std::cmp::min(50, data.len())]));
                let msg = Message::Channel(ChannelMessage::Data {
                    channel_id,
                    data,
                });
                match transport_out.send_message(&msg).await {
                    Ok(_) => log::debug!("Successfully sent PTY data to client"),
                    Err(e) => {
                        log::error!("Failed to send PTY data: {}", e);
                        break;
                    }
                }
            }
            log::debug!("PTY output forwarding task ended");
        });
        
        // Force the spawned task to start immediately
        tokio::task::yield_now().await;
        // Small delay to ensure PTY data starts flowing
        tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;
        
        // Handle input from client
        log::info!("Shell handler entering main receive loop");
        loop {
            log::info!("Shell handler waiting for message from client...");
            tokio::select! {
                result = transport.receive_message::<Message>() => {
                    log::info!("Shell handler received result from transport");
                    match result {
                        Ok(Message::Channel(ChannelMessage::Data { channel_id: ch, data })) if ch == channel_id => {
                            log::info!("Shell handler received {} bytes from client for PTY: {:?}",
                                data.len(), String::from_utf8_lossy(&data));
                            if tx_to_pty.send(data.clone()).await.is_err() {
                                log::error!("Failed to send data to PTY");
                                break;
                            }
                            log::info!("Shell handler successfully forwarded {} bytes to PTY", data.len());
                            log::info!("Shell handler continuing loop, waiting for next message");
                        }
                        Ok(Message::Channel(ChannelMessage::Close { channel_id: ch })) if ch == channel_id => {
                            log::info!("Channel {} closed by client", ch);
                            break;
                        }
                        // Route data for forwarded channels (-R)
                        Ok(Message::Channel(ChannelMessage::Data { channel_id: ch, data })) => {
                            if let Some(ref router) = self.channel_router {
                                if !router.route_data(ch, data).await {
                                    log::warn!("No handler for forwarded channel {} data", ch);
                                }
                            }
                        }
                        // Handle Channel::Accept for forwarded channels
                        Ok(Message::Channel(ChannelMessage::Accept { channel_id: ch, .. })) if ch != channel_id => {
                            if let Some(ref router) = self.channel_router {
                                // Signal accept by sending an empty vec (handler checks for this)
                                let _ = router.route_data(ch, Vec::new()).await;
                            }
                        }
                        // Handle window resize
                        Ok(Message::Channel(ChannelMessage::WindowChange { channel_id: ch, width_chars, height_chars, .. })) if ch == channel_id => {
                            log::info!("Shell handler resizing PTY to {}x{}", width_chars, height_chars);
                            let ws = libc::winsize {
                                ws_row: height_chars as u16,
                                ws_col: width_chars as u16,
                                ws_xpixel: 0,
                                ws_ypixel: 0,
                            };
                            unsafe {
                                if libc::ioctl(pty_master_fd, libc::TIOCSWINSZ, &ws) != 0 {
                                    log::warn!("Failed to resize PTY: {}", std::io::Error::last_os_error());
                                }
                            }
                        }
                        // Route close/eof for forwarded channels
                        Ok(Message::Channel(ChannelMessage::Close { channel_id: ch })) => {
                            if let Some(ref router) = self.channel_router {
                                router.remove(ch).await;
                            }
                        }
                        Ok(Message::Channel(ChannelMessage::Eof { channel_id: ch })) if ch != channel_id => {
                            if let Some(ref router) = self.channel_router {
                                router.remove(ch).await;
                            }
                        }
                        Ok(_) => {}
                        Err(e) => {
                            log::error!("Shell handler transport receive error: {}", e);
                            break;
                        }
                    }
                }
                _ = process.wait() => {
                    log::info!("Shell process exited");
                    break;
                }
            }
        }
        
        // Clean up
        let _ = process.kill().await;
        output_task.abort();
        
        log::info!("Shell session ended for user {} on channel {}", self.username, self.channel_id);
        
        // Send EOF
        let eof = Message::Channel(ChannelMessage::Eof { channel_id: self.channel_id });
        let _ = self.transport.send_message(&eof).await;
        
        Ok(())
    }
}
/// Path of the terminal open on `fd`, if any.
fn tty_name(fd: libc::c_int) -> Option<std::path::PathBuf> {
    let mut buf = vec![0 as libc::c_char; 256];
    let rc = unsafe { libc::ttyname_r(fd, buf.as_mut_ptr(), buf.len()) };
    if rc != 0 {
        return None;
    }
    let name = unsafe { std::ffi::CStr::from_ptr(buf.as_ptr()) };
    Some(std::path::PathBuf::from(name.to_string_lossy().into_owned()))
}
