//! Flow control per channel (protocol 0.5), against a real server started
//! in this test.
//!
//! What was wrong until 0.7.0: nothing counted a channel's window. Data for
//! a channel waited in a queue of fixed length, and when the queue was full
//! the task that reads the connection waited with it. So one reader that
//! stopped reading (a forwarded connection nobody reads, a command's output
//! piped into a program that waits) held up every other channel of the
//! connection, on either side.
//!
//! Now each side sends on a channel only what its window allows, and room
//! is given back as the data is really taken. A reader that stops reading
//! stops its own sender, after about one window, and nothing else.
//!
//! The client reads its identity from `$HOME`, which is process wide, so
//! this file holds a single test.

use base64::Engine;
use qssh::account::Account;
use qssh::crypto::PqKeyExchange;
use qssh::port_forward::PortForwardManager;
use qssh::server::{QsshServer, QsshServerConfig};
use qssh::{HostKeyChecking, QsshClient, QsshConfig};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

async fn login(port: u16, username: &str, known_hosts: &std::path::Path) -> QsshClient {
    let config = QsshConfig {
        server: format!("127.0.0.1:{}", port),
        username: username.to_string(),
        strict_host_key_checking: HostKeyChecking::AcceptNew,
        known_hosts_file: Some(known_hosts.to_path_buf()),
        ..QsshConfig::default()
    };
    let mut client = QsshClient::new(config);
    tokio::time::timeout(Duration::from_secs(120), client.connect())
        .await
        .expect("login did not finish")
        .expect("login failed");
    client
}

/// Bytes that are not text and differ with the seed.
fn contents(len: usize, seed: u32) -> Vec<u8> {
    let mut x = seed.wrapping_mul(2654435761).wrapping_add(1);
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            (x >> 8) as u8
        })
        .collect()
}

/// What the target answers to a request: every byte turned over.
fn answer_to(request: &[u8]) -> Vec<u8> {
    request.iter().map(|b| !b).collect()
}

/// A service that reads a whole request, to the end its client announces by
/// closing its sending half, and only then answers and closes. A forward
/// that closes both directions at the first end never delivers the answer.
async fn start_target() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut request = Vec::new();
                if stream.read_to_end(&mut request).await.is_ok() {
                    let _ = stream.write_all(&answer_to(&request)).await;
                    let _ = stream.shutdown().await;
                }
            });
        }
    });
    addr
}


/// The byte at a place in a source's stream: checked without keeping a copy.
fn stream_byte(at: u64) -> u8 {
    (at.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 56) as u8
}

/// A service that sends `total` bytes to whoever connects, as fast as they
/// are taken, then closes. The counter says how many it has managed to
/// write so far, all connections together (one connection per source here).
async fn start_source(total: u64) -> (SocketAddr, Arc<AtomicU64>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let written = Arc::new(AtomicU64::new(0));
    let counter = written.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let counter = counter.clone();
            tokio::spawn(async move {
                let mut at = 0u64;
                while at < total {
                    let n = (total - at).min(64 * 1024);
                    let chunk: Vec<u8> = (at..at + n).map(stream_byte).collect();
                    if stream.write_all(&chunk).await.is_err() {
                        return;
                    }
                    at += n;
                    counter.fetch_add(n, Ordering::SeqCst);
                }
                let _ = stream.shutdown().await;
            });
        }
    });
    (addr, written)
}

/// A service that reads nothing of what it is sent until it is told to,
/// then reads to the end and checks every byte. The number it gives back at
/// the end is how many bytes it read.
async fn start_sink(start: Arc<Notify>) -> (SocketAddr, tokio::sync::oneshot::Receiver<u64>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (done_tx, done_rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        start.notified().await;
        let mut at = 0u64;
        let mut buf = vec![0u8; 256 * 1024];
        loop {
            let n = stream.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            for (i, byte) in buf[..n].iter().enumerate() {
                assert!(*byte == stream_byte(at + i as u64), "a sink was sent a wrong byte at {}", at + i as u64);
            }
            at += n as u64;
        }
        let _ = done_tx.send(at);
    });
    (addr, done_rx)
}

/// Write a source's stream of `total` bytes into `via`, then close. The
/// counter says how many bytes have been accepted so far.
fn write_stream_into(via: SocketAddr, total: u64) -> Arc<AtomicU64> {
    let written = Arc::new(AtomicU64::new(0));
    let counter = written.clone();
    tokio::spawn(async move {
        let mut stream = TcpStream::connect(via).await.unwrap();
        let mut at = 0u64;
        while at < total {
            let n = (total - at).min(64 * 1024);
            let chunk: Vec<u8> = (at..at + n).map(stream_byte).collect();
            stream.write_all(&chunk).await.unwrap();
            at += n;
            counter.fetch_add(n, Ordering::SeqCst);
        }
        let _ = stream.shutdown().await;
        // Keep the connection until the other end has closed.
        let mut rest = Vec::new();
        let _ = stream.read_to_end(&mut rest).await;
    });
    written
}

/// Wait until a source has stopped making progress, and say where.
async fn where_it_stopped(written: &AtomicU64) -> u64 {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let before = written.load(Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(500)).await;
        let after = written.load(Ordering::SeqCst);
        if after == before && after > 0 {
            return after;
        }
        assert!(Instant::now() < deadline, "the source never settled (at {after} bytes)");
    }
}

/// Read a source's whole stream from `stream` and check every byte.
async fn read_whole_stream(stream: &mut TcpStream, total: u64, what: &str) {
    let mut at = 0u64;
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = tokio::time::timeout(Duration::from_secs(60), stream.read(&mut buf))
            .await
            .unwrap_or_else(|_| panic!("{what}: nothing more came after {at} of {total} bytes"))
            .unwrap_or_else(|e| panic!("{what}: broke after {at} bytes: {e}"));
        if n == 0 {
            break;
        }
        for (i, byte) in buf[..n].iter().enumerate() {
            assert!(*byte == stream_byte(at + i as u64), "{what}: byte {} is wrong", at + i as u64);
        }
        at += n as u64;
    }
    assert_eq!(at, total, "{what}: the stream was cut");
}

/// Several conversations at once through a forward: all must come back
/// whole. Used while something else on the same connection is stuck.
async fn conversations(via: SocketAddr, seed: u32, what: &str) {
    let mut all = Vec::new();
    for n in 0..12u32 {
        all.push(tokio::spawn(async move {
            let request = contents(150_000 + n as usize * 997, seed + n);
            let answer = try_exchange_within(via, &request, Duration::from_secs(25)).await;
            matches!(answer, Some(Ok(a)) if a == answer_to(&request))
        }));
    }
    for (n, one) in all.into_iter().enumerate() {
        assert!(one.await.unwrap(), "{what}: conversation {n} did not come back whole");
    }
}

async fn try_exchange_within(via: SocketAddr, request: &[u8], limit: Duration) -> Option<std::io::Result<Vec<u8>>> {
    let work = async {
        let mut stream = TcpStream::connect(via).await?;
        stream.write_all(request).await?;
        stream.shutdown().await?;
        let mut answer = Vec::new();
        stream.read_to_end(&mut answer).await?;
        Ok(answer)
    };
    tokio::time::timeout(limit, work).await.ok()
}

const MIB: u64 = 1024 * 1024;

#[tokio::test(flavor = "multi_thread")]
async fn a_reader_that_stops_reading_stops_its_own_sender_and_nothing_else() {
    let home = tempfile::tempdir().unwrap();
    std::env::set_var("HOME", home.path());
    std::env::set_var("QSSH_AUDIT_LOG", home.path().join("audit.jsonl"));
    let me = Account::lookup(&whoami::username()).unwrap();

    let user_key = PqKeyExchange::new().unwrap();
    let b64 = base64::engine::general_purpose::STANDARD;
    let dir = home.path().join(".qssh");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("id_qssh"),
        format!(
            "-----BEGIN QSSH PRIVATE KEY-----\nAlgorithm: Falcon-512\n{}\n-----END QSSH PRIVATE KEY-----\n",
            b64.encode(&user_key.falcon_sk)
        ),
    )
    .unwrap();
    let public = b64.encode(&user_key.falcon_pk);
    std::fs::write(dir.join("id_qssh.pub"), format!("qssh-falcon512 {public} t@h\n")).unwrap();
    let known_hosts = home.path().join("known_hosts");
    let auth_base = home.path().join("server-side");
    let key_file = auth_base.join(&me.name).join(".qssh").join("authorized_keys");
    std::fs::create_dir_all(key_file.parent().unwrap()).unwrap();
    std::fs::write(&key_file, format!("qssh-falcon512 {public} t@h\n")).unwrap();
    std::env::set_var("QSSH_AUTH_PATH", &auth_base);

    let port = free_port();
    let server = QsshServer::new(QsshServerConfig::new(&format!("127.0.0.1:{}", port)).unwrap());
    let _server_task = tokio::spawn(async move { server.start().await });
    tokio::time::sleep(Duration::from_millis(300)).await;


    let target = start_target().await;

    // ── A connection that only forwards ────────────────────────────────
    // Two sources of 64 MiB each. One is reached through a forward of ours
    // (its bytes come server to client), the other through a listener we
    // ask of the server (its bytes go client to server).
    let total = 64 * MIB;
    let (source_down, written_down) = start_source(total).await;
    let (source_up, written_up) = start_source(total).await;
    // And two services that do not read what they are sent until told to:
    // one reached through a forward of ours (the bytes go client to
    // server, and it is the server that cannot hand them on), one through
    // a listener on the server (server to client, and we cannot).
    let start_reading = Arc::new(Notify::new());
    let (sink_there, read_there) = start_sink(start_reading.clone()).await;
    let (sink_here, read_here) = start_sink(start_reading.clone()).await;

    let mut client = login(port, &me.name, &known_hosts).await;
    let forwards = PortForwardManager::new(Arc::new(client.transport().unwrap().clone()));
    let remote_port = free_port();
    forwards
        .start_remote_forward(([127, 0, 0, 1], remote_port).into(), source_up.ip().to_string(), source_up.port())
        .await
        .expect("the server refused to listen");
    let remote_sink_port = free_port();
    forwards
        .start_remote_forward(([127, 0, 0, 1], remote_sink_port).into(), sink_here.ip().to_string(), sink_here.port())
        .await
        .expect("the server refused to listen a second time");
    let local_sink: SocketAddr = ([127, 0, 0, 1], free_port()).into();
    forwards.start_local_forward(local_sink, sink_there.ip().to_string(), sink_there.port()).await.unwrap();
    let local_source: SocketAddr = ([127, 0, 0, 1], free_port()).into();
    forwards.start_local_forward(local_source, source_down.ip().to_string(), source_down.port()).await.unwrap();
    let local: SocketAddr = ([127, 0, 0, 1], free_port()).into();
    forwards.start_local_forward(local, target.ip().to_string(), target.port()).await.unwrap();
    client.set_remote_forward_state(forwards.remote_registry(), forwards.channel_router());
    let client = Arc::new(client);
    let reader = client.clone();
    let forward_loop = tokio::spawn(async move { reader.run_forward_loop().await });

    // 1. Two connections that nobody reads: one on our side, one on the
    //    server's. Each source must stop long before its 64 MiB: what it
    //    wrote sits in TCP buffers and in one window, not in a queue that
    //    grows as long as the source goes on.
    let mut unread_here = TcpStream::connect(local_source).await.unwrap();
    let mut unread_there = TcpStream::connect(("127.0.0.1", remote_port)).await.unwrap();
    //    And two that are written to while their far end does not read.
    let into_there = write_stream_into(local_sink, total);
    let into_here = write_stream_into(([127, 0, 0, 1], remote_sink_port).into(), total);
    let stopped_down = where_it_stopped(&written_down).await;
    let stopped_up = where_it_stopped(&written_up).await;
    let stopped_into_there = where_it_stopped(&into_there).await;
    let stopped_into_here = where_it_stopped(&into_here).await;
    assert!(
        stopped_into_there < total / 2,
        "a forward whose target does not read took {stopped_into_there} bytes: nothing stops the sender"
    );
    assert!(
        stopped_into_here < total / 2,
        "a listener on the server whose target does not read took {stopped_into_here} bytes: nothing stops the sender"
    );
    assert!(
        stopped_down < total / 2,
        "a forward nobody reads on our side took {stopped_down} bytes from its source: nothing stops the sender"
    );
    assert!(
        stopped_up < total / 2,
        "a forward nobody reads on the server's side took {stopped_up} bytes from its source: nothing stops the sender"
    );

    // 2. While both are stuck, the rest of the connection goes on: twelve
    //    conversations at once through another forward come back whole.
    conversations(local, 1000, "with four forwards stuck").await;

    // 3. Nobody read, so nothing more moved.
    for (written, what) in [(&written_down, "down"), (&written_up, "up"), (&into_there, "into there"), (&into_here, "into here")] {
        assert!(written.load(Ordering::SeqCst) < total / 2, "{what}: went on while nobody read");
    }

    // 4. The readers start reading: both streams arrive whole and exact.
    let (down, up) = tokio::join!(
        read_whole_stream(&mut unread_here, total, "the forward read late on our side"),
        read_whole_stream(&mut unread_there, total, "the forward read late on the server's side"),
    );
    let _ = (down, up);
    assert_eq!(written_down.load(Ordering::SeqCst), total);
    assert_eq!(written_up.load(Ordering::SeqCst), total);
    //    The two services start reading: each gets every byte.
    start_reading.notify_waiters();
    for (read, what) in [(read_there, "the forward's target"), (read_here, "the listener's target")] {
        let read = tokio::time::timeout(Duration::from_secs(90), read)
            .await
            .unwrap_or_else(|_| panic!("{what} never got the end of what it was sent"))
            .unwrap();
        assert_eq!(read, total, "{what} was sent a cut stream");
    }

    // 5. And the connection is as good as before.
    conversations(local, 2000, "after the stuck forwards were read").await;
    forward_loop.abort();

    // ── A connection that runs commands, with a forward ────────────────
    let mut client = login(port, &me.name, &known_hosts).await;
    let forwards = PortForwardManager::new(Arc::new(client.transport().unwrap().clone()));
    let local: SocketAddr = ([127, 0, 0, 1], free_port()).into();
    forwards.start_local_forward(local, target.ip().to_string(), target.port()).await.unwrap();
    client.set_remote_forward_state(forwards.remote_registry(), forwards.channel_router());

    // 6. A command whose output we do not read: 40 MB of it, into a pipe of
    //    64 KiB that nobody empties. The command must be stopped by it (the
    //    file it makes when it is done does not appear), a forward of the
    //    same connection still works, and once the pipe is read the whole
    //    output arrives with the command's exit status.
    let done_mark = home.path().join("command-done");
    let command = format!("head -c 40000000 /dev/zero; touch '{}'; exit 7", done_mark.display());
    let (mut pipe_in, mut pipe_out) = tokio::io::duplex(64 * 1024);
    let client_ref = &client;
    let run_command = async move {
        let mut err = Vec::new();
        let status = client_ref.exec_stream(&command, None, &mut pipe_in, &mut err).await;
        drop(pipe_in);
        status
    };
    let mark = done_mark.clone();
    let meanwhile = async move {
        tokio::time::sleep(Duration::from_secs(3)).await;
        assert!(
            !mark.exists(),
            "a command whose output nobody reads ran to its end: its 40 MB are waiting in memory somewhere"
        );
        conversations(local, 3000, "with a command's output stuck").await;
        assert!(!mark.exists(), "the command ran to its end while its output was not read");
        let mut received = 0u64;
        let mut buf = vec![0u8; 256 * 1024];
        loop {
            let n = pipe_out.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            assert!(buf[..n].iter().all(|b| *b == 0), "the command's output is not what it printed");
            received += n as u64;
        }
        received
    };
    let (status, received) = tokio::time::timeout(Duration::from_secs(120), async { tokio::join!(run_command, meanwhile) })
        .await
        .expect("the command with unread output never ended");
    assert_eq!(received, 40_000_000, "the command's output was cut");
    assert_eq!(status.expect("the command failed"), 7);
    assert!(done_mark.exists());

    //    After a command, forwards are served only while one of them still
    //    carries a connection: with none open this returns at once, and
    //    with one open it lasts as long as that one.
    tokio::time::timeout(Duration::from_secs(5), client.serve_forwards_while_in_use())
        .await
        .expect("with no forwarded connection open, the client stayed for its forwards")
        .unwrap();
    {
        let mut held = TcpStream::connect(local).await.unwrap();
        held.write_all(b"half a request").await.unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        let serving = client.serve_forwards_while_in_use();
        tokio::pin!(serving);
        assert!(
            tokio::time::timeout(Duration::from_millis(1500), &mut serving).await.is_err(),
            "the client left its forwards while one of them carried a connection"
        );
        let finish = async {
            held.write_all(b", and the rest").await.unwrap();
            held.shutdown().await.unwrap();
            let mut answer = Vec::new();
            held.read_to_end(&mut answer).await.unwrap();
            answer
        };
        tokio::pin!(finish);
        let mut served = false;
        let answer = loop {
            tokio::select! {
                ended = &mut serving, if !served => { ended.unwrap(); served = true; }
                answer = &mut finish => break answer,
                _ = tokio::time::sleep(Duration::from_secs(30)) => panic!("a forwarded conversation never ended"),
            }
        };
        assert!(answer == answer_to(b"half a request, and the rest"), "the conversation came back wrong");
        if !served {
            tokio::time::timeout(Duration::from_secs(5), &mut serving)
                .await
                .expect("the client stayed for its forwards after the last connection ended")
                .unwrap();
        }
    }

    // 7. A command that sends back all it is given: 24 MiB in, the same
    //    24 MiB out. Each direction waits for the other to make room; with
    //    the input sent from the loop that writes the output, both sides
    //    would wait for ever.
    let input = contents(24 * MIB as usize, 77);
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let mut cursor = std::io::Cursor::new(input.clone());
    let status = tokio::time::timeout(
        Duration::from_secs(120),
        client.exec_stream("cat", Some(&mut cursor), &mut out, &mut err),
    )
    .await
    .expect("a command that echoes a large input never ended")
    .expect("the echo failed");
    assert_eq!(status, 0);
    assert_eq!(out.len(), input.len(), "the echo was cut");
    assert!(out == input, "the echo differs from what was sent");

    // 8. A command that does not read its input: we cannot send it all,
    //    and the command's end still ends the call, with its output and
    //    status. The connection then serves the next command.
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let mut cursor = std::io::Cursor::new(contents(8 * MIB as usize, 78));
    let status = tokio::time::timeout(
        Duration::from_secs(60),
        client.exec_stream("sleep 2; echo unread; exit 3", Some(&mut cursor), &mut out, &mut err),
    )
    .await
    .expect("a command that does not read its input never ended")
    .expect("the command failed");
    assert_eq!((status, out.as_slice()), (3, &b"unread\n"[..]));
    assert!(cursor.position() < 8 * MIB, "8 MiB were sent to a command that read nothing");
    let (text, status) = client.exec_with_status("echo next").await.unwrap();
    assert_eq!((text.as_str(), status), ("next\n", 0));

    let _ = client.disconnect().await;

    // 9. A client that leaves while a command of its own is stopped by
    //    output nobody reads: the command does not stay behind, waiting for
    //    room that will never come. Its output is cut off and it ends.
    let mut client = login(port, &me.name, &known_hosts).await;
    let left_mark = home.path().join("left-behind-ended");
    let command = format!("head -c 40000000 /dev/zero; echo \"ended $?\" > '{}'", left_mark.display());
    {
        let (mut pipe_in, _pipe_out) = tokio::io::duplex(64 * 1024);
        let mut err = Vec::new();
        let stuck = tokio::time::timeout(
            Duration::from_secs(3),
            client.exec_stream(&command, None, &mut pipe_in, &mut err),
        )
        .await;
        assert!(stuck.is_err(), "the command with unread output ended by itself");
        assert!(!left_mark.exists());
    }
    let _ = client.disconnect().await;
    let mut ended = false;
    for _ in 0..100 {
        if left_mark.exists() {
            ended = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(ended, "a command whose client left while its output was stuck is still there, waiting");

    // 10. A client that leaves while a command of its own neither reads its
    //     input nor writes anything, waiting on something else (as `nc`
    //     behind a ProxyCommand waits for the far side): the command is
    //     ended with the connection, and so is what it started. Until 0.8.4
    //     it stayed, and the server's part of the connection with it.
    let mut client = login(port, &me.name, &known_hosts).await;
    let pid_file = home.path().join("silent-command-pids");
    let command = format!("sleep 300 & echo \"$$ $!\" > '{}'; wait", pid_file.display());
    {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let silent = tokio::time::timeout(
            Duration::from_secs(3),
            client.exec_stream(&command, None, &mut out, &mut err),
        )
        .await;
        assert!(silent.is_err(), "the silent command ended by itself");
    }
    let pids: Vec<String> = std::fs::read_to_string(&pid_file)
        .expect("the silent command did not write its process numbers")
        .split_whitespace()
        .map(str::to_string)
        .collect();
    assert_eq!(pids.len(), 2, "expected the shell's and its child's process numbers");
    // Running: listed by `ps` and not a zombie. A process that has ended but
    // whose parent ended before it waits for whoever adopts it to collect
    // it; in a container without an init process nobody does, and `kill -0`
    // would still find it.
    let alive = |pid: &str| {
        std::process::Command::new("ps")
            .args(["-o", "stat=", "-p", pid])
            .output()
            .map(|o| {
                let stat = String::from_utf8_lossy(&o.stdout);
                let stat = stat.trim();
                !stat.is_empty() && !stat.starts_with('Z')
            })
            .unwrap_or(false)
    };
    assert!(pids.iter().all(|p| alive(p)), "the silent command was not running");
    let _ = client.disconnect().await;
    let mut gone = false;
    for _ in 0..100 {
        if pids.iter().all(|p| !alive(p)) {
            gone = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let left: Vec<&String> = pids.iter().filter(|p| alive(p)).collect();
    // Do not leave them behind on the machine that runs the tests.
    for p in &left {
        let _ = std::process::Command::new("kill").args(["-9", p.as_str()]).status();
    }
    assert!(gone, "a silent command whose client left is still running: {left:?}");
}
