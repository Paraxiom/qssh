//! Shell handler using blocking threads for PTY I/O

use crate::{Result, QsshError, transport::{Transport, Message, ChannelMessage}};
use crate::port_forward::ForwardedChannelRouter;
use crate::pty_thread::PtyThread;
use tokio::process::Command;
use tokio::sync::mpsc;
use std::process::Stdio;
use std::os::unix::io::FromRawFd;

/// The terminal's end-of-input character (Ctrl-D).
const END_OF_INPUT: u8 = 0x04;
/// After the client's input has ended, the terminal is told so again after this long, then
/// after twice as long, and so on up to [`END_OF_INPUT_LONGEST_WAIT`], until the shell exits.
const END_OF_INPUT_FIRST_WAIT: std::time::Duration = std::time::Duration::from_millis(100);
const END_OF_INPUT_LONGEST_WAIT: std::time::Duration = std::time::Duration::from_secs(1);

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
    /// Where the messages that are not the shell's go while it runs.
    other_messages: Option<mpsc::Sender<Message>>,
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
        // The forced command of a restricted key: it runs on the terminal
        // in place of the login shell.
        forced_command: Option<String>,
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
        // (Closed in every other process this daemon starts; the shell gets
        // them as its standard streams.)
        let slave_stdin = crate::pty_thread::dup_cloexec(slave_fd);
        let slave_stdout = crate::pty_thread::dup_cloexec(slave_fd);
        let slave_stderr = crate::pty_thread::dup_cloexec(slave_fd);
        if slave_stdin < 0 || slave_stdout < 0 || slave_stderr < 0 {
            let error = std::io::Error::last_os_error();
            for fd in [slave_stdin, slave_stdout, slave_stderr] {
                if fd >= 0 {
                    unsafe { libc::close(fd) };
                }
            }
            return Err(QsshError::Io(error));
        }
        
        let shell = account.shell.clone();

        log::info!(
            "Starting shell {} for user {} (uid {}) with home {}",
            shell.display(),
            username,
            account.uid,
            account.home.display()
        );

        // The terminal belongs to the account for the session (group tty,
        // 0620, as with OpenSSH; never the account's shared primary group).
        if identity == crate::account::SessionIdentity::SwitchFromRoot {
            if let Some(tty) = tty_name(slave_fd) {
                account.give_terminal(&tty)?;
            }
        }

        // Spawn shell with PTY slave
        let mut cmd = Command::new(&shell);
        match &forced_command {
            Some(command) => cmd.arg("-c").arg(command),
            None => cmd.arg("-il"), // -i for interactive, -l for login shell
        };
        cmd.stdin(unsafe { Stdio::from_raw_fd(slave_stdin) })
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
            other_messages: None,
        })
    }
    
    /// Set an extra environment variable on the shell process (before run())
    pub fn set_env(&mut self, key: &str, value: &str) {
        self.process.env(key, value);
    }

    /// While the shell runs, its loop is the only reader of the
    /// connection. What it reads that is not the shell's (a forward being
    /// opened, a command on another channel, a request to listen, a ping)
    /// goes to `sender`, to be served as it would be without a shell.
    /// Until 0.6.0 those messages were dropped: a forward could not be
    /// used while the shell was open.
    pub fn set_other_messages(&mut self, sender: mpsc::Sender<Message>) {
        self.other_messages = Some(sender);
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
        // What the client types is given room back as the terminal takes
        // it (see `transport::flow`): declared before anything is read.
        transport.flow().give_back_by_hand(channel_id);
        let (tx_to_pty, mut rx_from_pty, original_slave_fd, mut written) = self.pty.start_threads();
        let transport_written = transport.clone();
        let written_task = tokio::spawn(async move {
            while let Some(bytes) = written.recv().await {
                transport_written.data_taken(channel_id, bytes).await;
            }
        });
        
        // NOW spawn the shell process - after PTY threads are ready
        log::debug!("Spawning shell process");
        // The command holds this process's copies of the terminal's shell
        // side. They must not outlive the spawn: while one stays open here,
        // the terminal never reports that the shell is gone, and the task
        // that carries the shell's output never ends by itself.
        let mut command = std::mem::replace(&mut self.process, Command::new("true"));
        let mut process = command.spawn()
            .map_err(QsshError::Io)?;
        drop(command);
        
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
        let mut output_task = tokio::spawn(async move {
            log::debug!("Starting PTY output forwarding task");
            while let Some(data) = rx_from_pty.recv().await {
                log::trace!("shell: {} bytes to the client", data.len());
                let msg = Message::Channel(ChannelMessage::Data {
                    channel_id,
                    data,
                });
                match transport_out.send_message(&msg).await {
                    Ok(_) => {}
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
        let mut exit_code: Option<u32> = None;
        // Once the client's input has ended: when the terminal is next told
        // so, and how long to wait after that. See `Eof` below.
        let mut end_of_input_again: Option<tokio::time::Instant> = None;
        let mut end_of_input_wait = END_OF_INPUT_FIRST_WAIT;
        loop {
            let said_again = async {
                match end_of_input_again {
                    Some(at) => tokio::time::sleep_until(at).await,
                    None => std::future::pending::<()>().await,
                }
            };
            tokio::select! {
                result = transport.receive_message::<Message>() => {
                    match result {
                        Ok(Message::Channel(ChannelMessage::Data { channel_id: ch, data })) if ch == channel_id => {
                            // Never the bytes themselves: they are what the
                            // user types, passwords included.
                            log::trace!("shell: {} bytes from the client", data.len());
                            // Never waits: the channel's window bounds
                            // this queue, so a shell that does not read
                            // its terminal holds up nothing else.
                            if tx_to_pty.send((data, true)).is_err() {
                                log::error!("Failed to send data to PTY");
                                break;
                            }
                        }
                        Ok(Message::Channel(ChannelMessage::Close { channel_id: ch })) if ch == channel_id => {
                            log::info!("Channel {} closed by client", ch);
                            break;
                        }
                        // The client's input has ended. On a terminal that
                        // is said with its end-of-input character (Ctrl-D);
                        // the session goes on until the shell exits.
                        //
                        // A terminal has no "closed" state for its input, and
                        // the character only means "end" to a reader that is
                        // waiting at the start of a line. Said once while the
                        // shell is still starting or while a command runs, it
                        // is lost on Linux: the terminal is in its line mode
                        // then, and when the shell comes back to read it finds
                        // a stray byte in its place. The shell stayed at its
                        // prompt and the session never ended. An input that
                        // has ended answers every read with "ended", so the
                        // character is said again, at growing intervals, until
                        // the shell leaves.
                        Ok(Message::Channel(ChannelMessage::Eof { channel_id: ch })) if ch == channel_id => {
                            log::debug!("shell: the client's input ended");
                            if tx_to_pty.send((vec![END_OF_INPUT], false)).is_err() {
                                break;
                            }
                            end_of_input_again = Some(tokio::time::Instant::now() + end_of_input_wait);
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
                        Ok(other) => {
                            if let Some(ref others) = self.other_messages {
                                if others.send(other).await.is_err() {
                                    log::debug!("shell: nobody serves the other messages any more");
                                }
                            }
                        }
                        Err(e) => {
                            log::error!("Shell handler transport receive error: {}", e);
                            break;
                        }
                    }
                }
                status = process.wait() => {
                    log::info!("Shell process exited");
                    exit_code = Some(status.ok().and_then(|s| s.code()).unwrap_or(255) as u32);
                    break;
                }
                _ = said_again => {
                    log::trace!("shell: the end of the input is said again");
                    if tx_to_pty.send((vec![END_OF_INPUT], false)).is_err() {
                        break;
                    }
                    end_of_input_wait = (end_of_input_wait * 2).min(END_OF_INPUT_LONGEST_WAIT);
                    end_of_input_again = Some(tokio::time::Instant::now() + end_of_input_wait);
                }
            }
        }
        
        // Clean up
        let _ = process.kill().await;
        // What the shell printed last is still on its way to the client:
        // let it out before the end is announced. The terminal's reader
        // ends when the shell's side of it closes; a process left behind
        // with the terminal open is not waited for.
        if tokio::time::timeout(tokio::time::Duration::from_millis(1500), &mut output_task)
            .await
            .is_err()
        {
            output_task.abort();
        }
        written_task.abort();
        
        log::info!("Shell session ended for user {} on channel {}", self.username, self.channel_id);
        
        // The shell's exit status, then the end of the channel.
        if let Some(exit_code) = exit_code {
            let status = Message::Channel(ChannelMessage::ExitStatus { channel_id: self.channel_id, exit_code });
            let _ = self.transport.send_message(&status).await;
        }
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
