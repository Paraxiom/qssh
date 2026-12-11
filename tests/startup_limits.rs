//! What a client that never logs in can do to `qsshd`.
//!
//! Until 0.8.0: a connection that sent nothing was kept for ever, such
//! connections were not counted against any limit (`--max-connections`
//! counts logins), and when they had used up the daemon's file descriptors
//! the next `accept` failed and the daemon exited, with every session open
//! on it.
//!
//! The daemon is the real program, started here on the loopback address.

use std::io::Read;
use std::net::TcpStream;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const QSSHD: &str = env!("CARGO_BIN_EXE_qsshd");

struct Daemon {
    child: Child,
    port: u16,
    _dir: tempfile::TempDir,
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

/// Start `qsshd` with `options`, allowed `descriptors` open files.
fn daemon(options: &[&str], descriptors: u64) -> Daemon {
    let dir = tempfile::tempdir().unwrap();
    let host_key = dir.path().join("host_key");
    let made = Command::new(QSSHD)
        .arg("--generate-keys")
        .arg("--host-key")
        .arg(&host_key)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(made.success(), "no host key");
    let port = free_port();
    let mut command = Command::new(QSSHD);
    command
        .arg("--listen")
        .arg(format!("127.0.0.1:{port}"))
        .arg("--host-key")
        .arg(&host_key)
        .args(options)
        .env("QSSH_AUDIT_LOG", dir.path().join("audit.jsonl"))
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    unsafe {
        command.pre_exec(move || {
            let limit = libc::rlimit { rlim_cur: descriptors, rlim_max: descriptors };
            if libc::setrlimit(libc::RLIMIT_NOFILE, &limit) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut daemon = Daemon { child: command.spawn().unwrap(), port, _dir: dir };
    // Until it listens. The connection that finds out is closed at once.
    let until = Instant::now() + Duration::from_secs(20);
    loop {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            break;
        }
        if let Some(status) = daemon.child.try_wait().unwrap() {
            panic!("qsshd did not start: {status}");
        }
        assert!(Instant::now() < until, "qsshd does not listen");
        std::thread::sleep(Duration::from_millis(50));
    }
    std::thread::sleep(Duration::from_millis(300));
    daemon
}

/// `true`: the server closed this connection within `wait`, having sent
/// nothing (a client that says nothing is sent nothing).
fn closed_by_the_server(stream: &mut TcpStream, wait: Duration) -> bool {
    stream.set_read_timeout(Some(wait)).unwrap();
    let mut byte = [0u8; 1];
    match stream.read(&mut byte) {
        Ok(0) => true,
        Ok(_) => false,
        Err(e) => !matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut),
    }
}

/// A connection to the daemon from the loopback address `127.0.0.<from>`.
/// Linux answers on every address of 127.0.0.0/8. Other systems (macOS)
/// have 127.0.0.1 alone unless an administrator adds more, and there this
/// is an error for any other `from`.
fn connect_from(from: u8, port: u16, wait: Duration) -> std::io::Result<TcpStream> {
    use socket2::{Domain, Socket, Type};
    let socket = Socket::new(Domain::IPV4, Type::STREAM, None)?;
    socket.bind(&std::net::SocketAddr::from(([127, 0, 0, from], 0)).into())?;
    socket.connect_timeout(&std::net::SocketAddr::from(([127, 0, 0, 1], port)).into(), wait)?;
    Ok(socket.into())
}

#[test]
fn connections_that_never_log_in_do_not_end_the_daemon() {
    // 64 descriptors, and more silent connections than that. They all come
    // from one address here, so that address is allowed more places than
    // there are descriptors: it is the daemon's descriptors that must run
    // out, and not the places of one address.
    let mut daemon = daemon(&["--max-startups-per-source", "200"], 64);
    // (Once the daemon is out of descriptors the connections wait to be
    // accepted, and when that queue is full a connection is not made.)
    let address = std::net::SocketAddr::from(([127, 0, 0, 1], daemon.port));
    let silent: Vec<TcpStream> = (0..120)
        .filter_map(|_| TcpStream::connect_timeout(&address, Duration::from_millis(500)).ok())
        .collect();
    std::thread::sleep(Duration::from_secs(2));
    if let Some(status) = daemon.child.try_wait().unwrap() {
        panic!(
            "qsshd exited ({status}) because of {} connections that had not logged in",
            silent.len()
        );
    }
    assert!(silent.len() >= 64, "only {} connections were made", silent.len());
    // And when they are gone it accepts again.
    drop(silent);
    std::thread::sleep(Duration::from_secs(1));
    assert!(TcpStream::connect(("127.0.0.1", daemon.port)).is_ok());
    assert!(daemon.child.try_wait().unwrap().is_none());
}

#[test]
fn a_connection_that_does_not_log_in_is_closed_after_the_grace_time() {
    let daemon = daemon(&["--login-grace-time", "1"], 1024);
    let mut silent = TcpStream::connect(("127.0.0.1", daemon.port)).unwrap();
    let started = Instant::now();
    assert!(
        closed_by_the_server(&mut silent, Duration::from_secs(10)),
        "a connection that sent nothing was still open after 10 seconds"
    );
    assert!(started.elapsed() >= Duration::from_millis(900), "closed before the grace time");
}

#[test]
fn only_so_many_connections_may_be_logging_in_at_once() {
    let daemon = daemon(&["--max-startups", "3", "--max-connections", "100"], 1024);
    let held: Vec<TcpStream> =
        (0..3).map(|_| TcpStream::connect(("127.0.0.1", daemon.port)).unwrap()).collect();
    std::thread::sleep(Duration::from_millis(300));
    // The fourth is closed at once; the three are kept (their grace time is two minutes).
    let mut fourth = TcpStream::connect(("127.0.0.1", daemon.port)).unwrap();
    assert!(closed_by_the_server(&mut fourth, Duration::from_secs(5)), "a fourth was let in");
    for mut one in held {
        assert!(!closed_by_the_server(&mut one, Duration::from_millis(200)));
    }
}

#[test]
fn one_address_cannot_take_every_place_of_those_logging_in() {
    let daemon = daemon(&["--max-startups", "6", "--max-startups-per-source", "2"], 1024);
    let held: Vec<TcpStream> =
        (0..2).map(|_| TcpStream::connect(("127.0.0.1", daemon.port)).unwrap()).collect();
    std::thread::sleep(Duration::from_millis(300));
    // A third from the same address is closed at once,
    let mut third = TcpStream::connect(("127.0.0.1", daemon.port)).unwrap();
    assert!(closed_by_the_server(&mut third, Duration::from_secs(5)), "a third was let in");
    // and somebody else still has a place. (Asked from a second loopback
    // address: always on Linux, and elsewhere only if the machine has one.)
    match connect_from(2, daemon.port, Duration::from_secs(2)) {
        Ok(mut other) => assert!(
            !closed_by_the_server(&mut other, Duration::from_millis(500)),
            "another address was refused because of the first one's connections"
        ),
        Err(e) if cfg!(not(target_os = "linux")) && e.kind() == std::io::ErrorKind::AddrNotAvailable => {
            eprintln!("this machine has no address 127.0.0.2: the second address was not tried");
        }
        Err(e) => panic!("no connection from a second address: {e}"),
    }
    // A place is free again when its connection is gone.
    drop(held);
    std::thread::sleep(Duration::from_millis(500));
    let mut again = TcpStream::connect(("127.0.0.1", daemon.port)).unwrap();
    assert!(!closed_by_the_server(&mut again, Duration::from_millis(500)), "no place was given back");
}

#[test]
fn the_largest_number_of_startups_that_can_be_asked_for_is_served() {
    let mut daemon = daemon(&["--max-startups", &usize::MAX.to_string()], 1024);
    let mut one = TcpStream::connect(("127.0.0.1", daemon.port)).unwrap();
    assert!(!closed_by_the_server(&mut one, Duration::from_millis(500)));
    assert!(daemon.child.try_wait().unwrap().is_none(), "qsshd ended");
}
