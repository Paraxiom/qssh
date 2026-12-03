//! This program's own input and outputs, read and written whatever mode
//! they were handed over in.
//!
//! A program that calls qssh as it would call ssh may hand it an input or
//! an output in non-blocking mode (rsync does, for the output): a write
//! then fails with "try again" whenever the other end is momentarily full,
//! instead of waiting. ssh copes with that. Until 0.7.0 qssh did not: such
//! a write was taken for an error, in the middle of a buffered write, and
//! bytes of the conversation were lost.
//!
//! Here a write that is told "try again" waits until the output takes
//! more, and a read that is told so waits until there is something. The
//! mode itself is left as it was found: it may be shared with the program
//! that called us.

use std::io;
use std::os::unix::io::RawFd;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

/// How much may wait between the session and one of our streams.
const PIPE: usize = 64 * 1024;

fn wait_until(fd: RawFd, events: libc::c_short) -> io::Result<()> {
    loop {
        let mut one = libc::pollfd { fd, events, revents: 0 };
        let rc = unsafe { libc::poll(&mut one, 1, -1) };
        if rc >= 0 {
            return Ok(());
        }
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
}

/// Write all of `buf` to `fd`, waiting whenever it takes no more.
pub fn write_all_patiently(fd: RawFd, mut buf: &[u8]) -> io::Result<()> {
    while !buf.is_empty() {
        let n = unsafe { libc::write(fd, buf.as_ptr() as *const libc::c_void, buf.len()) };
        if n > 0 {
            buf = &buf[n as usize..];
            continue;
        }
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "the output takes nothing"));
        }
        let e = io::Error::last_os_error();
        match e.kind() {
            io::ErrorKind::Interrupted => {}
            io::ErrorKind::WouldBlock => wait_until(fd, libc::POLLOUT)?,
            _ => return Err(e),
        }
    }
    Ok(())
}

/// Read from `fd` into `buf`, waiting until there is something. 0: the end.
pub fn read_patiently(fd: RawFd, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
        if n >= 0 {
            return Ok(n as usize);
        }
        let e = io::Error::last_os_error();
        match e.kind() {
            io::ErrorKind::Interrupted => {}
            io::ErrorKind::WouldBlock => wait_until(fd, libc::POLLIN)?,
            _ => return Err(e),
        }
    }
}

/// An output of this program (1 or 2) as something a session writes to.
/// When the session is done, drop (or shut down) the writer and wait for
/// the handle: only then has everything reached the output.
pub fn output(fd: RawFd) -> (DuplexStream, tokio::task::JoinHandle<io::Result<()>>) {
    let (writer, mut reader) = tokio::io::duplex(PIPE);
    let carrying = tokio::spawn(async move {
        let mut buf = vec![0u8; PIPE];
        loop {
            let n = reader.read(&mut buf).await?;
            if n == 0 {
                return Ok(());
            }
            let chunk = buf[..n].to_vec();
            tokio::task::spawn_blocking(move || write_all_patiently(fd, &chunk))
                .await
                .map_err(io::Error::other)??;
        }
    });
    (writer, carrying)
}

/// This program's input (0) as something a session reads from. It is read
/// by a thread of its own, which the end of the program ends.
pub fn input(fd: RawFd) -> DuplexStream {
    let (mut writer, reader) = tokio::io::duplex(PIPE);
    let runtime = tokio::runtime::Handle::current();
    std::thread::spawn(move || {
        let mut buf = vec![0u8; PIPE];
        loop {
            match read_patiently(fd, &mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if runtime.block_on(writer.write_all(&buf[..n])).is_err() {
                        break; // nobody reads our input any more
                    }
                }
            }
        }
        // Dropping the writer is the end of the input.
    });
    reader
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::os::unix::io::AsRawFd;
    use std::os::unix::net::UnixStream;

    fn pattern(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i as u32).wrapping_mul(2654435761).to_be_bytes()[0]).collect()
    }

    /// What rsync hands over: an output in non-blocking mode, read by a
    /// program that is sometimes slow. Every byte must arrive, in order.
    #[test]
    fn an_output_that_says_try_again_is_waited_for() {
        let (ours, mut theirs) = UnixStream::pair().unwrap();
        ours.set_nonblocking(true).unwrap();
        let sent = pattern(6 * 1024 * 1024);
        let expected = sent.clone();
        let reader = std::thread::spawn(move || {
            let mut got = Vec::new();
            let mut buf = vec![0u8; 8192];
            loop {
                let n = theirs.read(&mut buf).unwrap();
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&buf[..n]);
                if got.len() % (512 * 1024) < 8192 {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
            }
            got
        });
        // The plain way fails on such an output, which is the fault: sooner
        // or later a write is told "try again".
        let mut refused = false;
        let mut offset = 0;
        while offset < sent.len() {
            let end = (offset + 64 * 1024).min(sent.len());
            if !refused {
                let n = unsafe {
                    libc::write(ours.as_raw_fd(), sent[offset..end].as_ptr() as *const libc::c_void, end - offset)
                };
                if n < 0 {
                    assert_eq!(io::Error::last_os_error().kind(), io::ErrorKind::WouldBlock);
                    refused = true;
                } else {
                    offset += n as usize;
                }
                continue;
            }
            write_all_patiently(ours.as_raw_fd(), &sent[offset..end]).unwrap();
            offset = end;
        }
        assert!(refused, "the output never said try again: the test proves nothing");
        drop(ours);
        let got = reader.join().unwrap();
        assert_eq!(got.len(), expected.len(), "bytes were lost");
        assert!(got == expected, "bytes arrived changed or out of order");
    }

    #[test]
    fn an_input_that_says_try_again_is_waited_for() {
        let (ours, mut theirs) = UnixStream::pair().unwrap();
        ours.set_nonblocking(true).unwrap();
        let writer = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(150));
            theirs.write_all(b"late words").unwrap();
        });
        let mut buf = [0u8; 64];
        // Nothing is there yet: the plain read says "try again".
        let plain = unsafe { libc::read(ours.as_raw_fd(), buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
        assert!(plain < 0 && io::Error::last_os_error().kind() == io::ErrorKind::WouldBlock);
        let n = read_patiently(ours.as_raw_fd(), &mut buf).unwrap();
        assert_eq!(&buf[..n], b"late words");
        writer.join().unwrap();
        // And the end is the end.
        assert_eq!(read_patiently(ours.as_raw_fd(), &mut buf).unwrap(), 0);
    }
}
