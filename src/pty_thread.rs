//! PTY handler using blocking thread (the reliable approach)

use crate::{Result, QsshError};
use std::os::unix::io::{RawFd, FromRawFd};
use tokio::sync::mpsc;
use std::io::{Read, Write};

pub struct PtyThread {
    master_fd: RawFd,
    slave_fd: RawFd,
}

/// A copy of a descriptor that is closed in every process started from this
/// one (`FD_CLOEXEC`), or -1.
///
/// Until 0.8.0 the descriptors of a terminal were plain `openpty` and `dup`
/// descriptors, which every later child process inherits: the command or the
/// shell of *another* session, another account's on a daemon that runs as
/// root, was started holding the controlling side of this session's
/// terminal, and could read what its user saw and type into its shell.
pub fn dup_cloexec(fd: RawFd) -> RawFd {
    unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) }
}

impl PtyThread {
    /// A new terminal. Neither of its descriptors may be inherited by a
    /// process this daemon starts (see `dup_cloexec`); the session's own
    /// shell gets the shell side as its standard streams, which is all it
    /// needs.
    #[cfg(target_os = "linux")]
    pub fn new() -> Result<Self> {
        // Both sides are opened close-on-exec, in the one call that opens
        // them. `openpty` followed by `fcntl` leaves a moment in which
        // another thread of the daemon can start another session's
        // process, which then holds this terminal.
        let failed = || QsshError::Io(std::io::Error::last_os_error());
        let master_fd = unsafe { libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC) };
        if master_fd < 0 {
            return Err(failed());
        }
        // From here on a drop closes what is open.
        let mut pty = Self { master_fd, slave_fd: -1 };
        let mut name = [0 as libc::c_char; 128];
        unsafe {
            if libc::grantpt(master_fd) != 0 || libc::unlockpt(master_fd) != 0 {
                return Err(failed());
            }
            let error = libc::ptsname_r(master_fd, name.as_mut_ptr(), name.len());
            if error != 0 {
                return Err(QsshError::Io(std::io::Error::from_raw_os_error(error)));
            }
            pty.slave_fd = libc::open(name.as_ptr(), libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC);
        }
        if pty.slave_fd < 0 {
            return Err(failed());
        }
        Ok(pty)
    }

    /// A new terminal. Here the descriptors are made close-on-exec after
    /// they are opened: this system's `posix_openpt` does not take the
    /// flag, and a process started by another thread in between still
    /// inherits them.
    #[cfg(not(target_os = "linux"))]
    pub fn new() -> Result<Self> {
        let mut master_fd: libc::c_int = 0;
        let mut slave_fd: libc::c_int = 0;

        unsafe {
            let result = libc::openpty(&mut master_fd, &mut slave_fd,
                           std::ptr::null_mut(),
                           std::ptr::null_mut(),
                           std::ptr::null_mut());

            if result != 0 {
                return Err(QsshError::Io(std::io::Error::last_os_error()));
            }
        }

        // From here on a drop closes both.
        let pty = Self { master_fd, slave_fd };
        for fd in [master_fd, slave_fd] {
            let set = unsafe {
                let flags = libc::fcntl(fd, libc::F_GETFD);
                flags != -1 && libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) != -1
            };
            if !set {
                return Err(QsshError::Io(std::io::Error::last_os_error()));
            }
        }

        Ok(pty)
    }
    
    pub fn slave_fd(&self) -> RawFd {
        self.slave_fd
    }

    pub fn master_fd(&self) -> RawFd {
        self.master_fd
    }
    
    pub fn set_size(&self, rows: u16, cols: u16) -> Result<()> {
        let winsize = libc::winsize {
            ws_row: rows,
            ws_col: cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        
        unsafe {
            if libc::ioctl(self.master_fd, libc::TIOCSWINSZ, &winsize) != 0 {
                return Err(QsshError::Io(std::io::Error::last_os_error()));
            }
        }
        
        Ok(())
    }
    
    /// Start blocking I/O threads for PTY
    /// Takes ownership and consumes self to prevent Drop from being called
    /// Returns (tx_to_pty, rx_from_pty, slave_fd, written) - caller owns slave_fd
    ///
    /// The queue to the terminal has no limit of its own: the session never
    /// waits to put what the client typed into it. Its bound is the
    /// channel's window. Each entry says whether its bytes came from the
    /// client (`true`); when those have really been written to the terminal
    /// their count comes out of `written`, and that is when the client is
    /// given the room back.
    pub fn start_threads(mut self) -> (ToPty, mpsc::Receiver<Vec<u8>>, RawFd, mpsc::UnboundedReceiver<usize>) {
        let (tx_to_pty, mut rx_to_pty) = mpsc::unbounded_channel::<(Vec<u8>, bool)>();
        let (tx_from_pty, rx_from_pty) = mpsc::channel::<Vec<u8>>(256);
        let (written_tx, written_rx) = mpsc::unbounded_channel::<usize>();
        
        let master_fd = self.master_fd;
        let slave_fd = self.slave_fd;
        
        // Mark FDs as consumed so Drop doesn't close them
        self.master_fd = -1;
        self.slave_fd = -1;
        
        // Thread to write to PTY
        let master_fd_write = dup_cloexec(master_fd);
        std::thread::spawn(move || {
            log::debug!("PTY write thread started");
            let mut master = unsafe { std::fs::File::from_raw_fd(master_fd_write) };
            let mut writable = true;
            while let Some((data, from_client)) = rx_to_pty.blocking_recv() {
                log::trace!("PTY write thread: {} bytes", data.len());
                if writable {
                    if let Err(e) = master.write_all(&data).and_then(|_| master.flush()) {
                        // The terminal is gone. What still comes is thrown
                        // away, and still counted: the client must not wait
                        // for room that would never come back.
                        log::debug!("PTY write error: {}", e);
                        writable = false;
                    }
                }
                if from_client && written_tx.send(data.len()).is_err() {
                    break;
                }
            }
            log::debug!("PTY write thread exiting");
        });
        
        // Thread to read from PTY
        let master_fd_read = dup_cloexec(master_fd);
        std::thread::spawn(move || {
            log::debug!("PTY read thread started");
            let mut master = unsafe { std::fs::File::from_raw_fd(master_fd_read) };
            let mut buffer = vec![0u8; 4096];
            loop {
                match master.read(&mut buffer) {
                    Ok(0) => {
                        log::debug!("PTY read thread got EOF");
                        break;
                    }
                    Ok(n) => {
                        log::debug!("PTY read thread got {} bytes", n);
                        if tx_from_pty.blocking_send(buffer[..n].to_vec()).is_err() {
                            log::debug!("PTY read thread channel closed");
                            break;
                        }
                    }
                    Err(e) => {
                        log::debug!("PTY read thread error: {}", e);
                        break;
                    }
                }
            }
            log::debug!("PTY read thread exiting");
        });
        
        // Close the original master FD since we duplicated it
        unsafe { libc::close(master_fd); }
        
        // Return slave_fd to be closed by the shell when it exits
        // We don't close it here as the shell process is using it
        
        (tx_to_pty, rx_from_pty, slave_fd, written_rx)
    }
}

/// The queue of bytes for a terminal: the bytes, and whether they came from
/// the client (and so count against the channel's window).
pub type ToPty = mpsc::UnboundedSender<(Vec<u8>, bool)>;

impl Drop for PtyThread {
    fn drop(&mut self) {
        unsafe {
            if self.master_fd != -1 {
                libc::close(self.master_fd);
            }
            if self.slave_fd != -1 {
                libc::close(self.slave_fd);
            }
        }
    }
}