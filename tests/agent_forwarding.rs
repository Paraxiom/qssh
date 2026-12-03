//! Agent forwarding (`qssh -A`), against a real server started in this
//! test, with a stand-in for the local agent.
//!
//! What was wrong until 0.7.0:
//! - on the server, each connection to the forwarded agent's socket read
//!   the session's connection itself, beside the session's own reader:
//!   whichever read first took the other's messages;
//! - only a shell on a terminal was told where the socket is, and under
//!   the name OpenSSH's tools read, though this agent does not speak their
//!   protocol;
//! - the client carried a channel to its agent whether or not agent
//!   forwarding had been asked for (see the unit test in `client.rs`).
//!
//! The client reads its identity and its agent's socket from the
//! environment, which is process wide, so this file holds a single test.

use base64::Engine;
use qssh::account::Account;
use qssh::crypto::PqKeyExchange;
use qssh::server::{QsshServer, QsshServerConfig};
use qssh::{HostKeyChecking, QsshClient, QsshConfig};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};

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


/// A stand-in for the local agent: to each line it is sent it answers
/// `agent: ` and the line turned over. Counts the connections it gets.
fn start_agent(path: &std::path::Path) -> Arc<AtomicU32> {
    let listener = UnixListener::bind(path).unwrap();
    let connections = Arc::new(AtomicU32::new(0));
    let counter = connections.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            counter.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let (read, mut write) = stream.into_split();
                let mut lines = BufReader::new(read).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    let turned: String = line.chars().rev().collect();
                    if write.write_all(format!("agent: {turned}\n").as_bytes()).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    connections
}

/// Ask the agent behind `socket` to turn `line` over.
async fn ask(socket: &str, line: &str) -> String {
    let work = async {
        let mut stream = UnixStream::connect(socket).await.expect("the forwarded socket does not answer");
        // The other end may close without reading what is written to it (step 4: an agent that
        // is gone). macOS then ends the conversation; Linux resets it, and may refuse the write
        // itself. All of these say the same thing, that nothing more will come, so they end the
        // answer here. What the answer must be is decided by the caller's comparison.
        let ended = |e: &std::io::Error| {
            matches!(
                e.kind(),
                std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::NotConnected
            )
        };
        let mut answer = String::new();
        if let Err(e) = stream.write_all(format!("{line}\n").as_bytes()).await {
            assert!(ended(&e), "writing to the forwarded socket: {e}");
            return answer;
        }
        if let Err(e) = stream.shutdown().await {
            assert!(ended(&e), "closing our side of the forwarded socket: {e}");
        }
        if let Err(e) = stream.read_to_string(&mut answer).await {
            assert!(ended(&e), "reading the agent's answer: {e}");
        }
        answer
    };
    tokio::time::timeout(Duration::from_secs(20), work).await.expect("no answer came from the agent")
}

#[tokio::test(flavor = "multi_thread")]
async fn a_forwarded_agent_is_reached_from_the_server_and_only_when_asked() {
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


    let agent_socket = home.path().join("agent.sock");
    let agent_connections = start_agent(&agent_socket);
    std::env::set_var("QSSH_AUTH_SOCK", &agent_socket);
    let where_is_it = "echo \"socket=$QSSH_AUTH_SOCK\"";

    // 1. Without -A: no socket is made on the server for this session, and
    //    our agent hears nothing.
    let mut plain = login(port, &me.name, &known_hosts).await;
    //    (And a display asked for is refused in so many words: X11
    //    forwarding is not available in this version. Until 0.7.0 the
    //    server said yes and carried nothing.)
    {
        use qssh::transport::{ChannelMessage, Message};
        let transport = plain.transport().unwrap();
        transport
            .send_message(&Message::Channel(ChannelMessage::X11Request {
                channel_id: 0,
                single_connection: false,
                auth_protocol: "MIT-MAGIC-COOKIE-1".into(),
                auth_cookie: "00".repeat(16),
                screen_number: 0,
            }))
            .await
            .unwrap();
        let answer = tokio::time::timeout(Duration::from_secs(10), transport.receive_message::<Message>())
            .await
            .expect("no answer to a display asked for")
            .unwrap();
        match answer {
            Message::Channel(ChannelMessage::RequestFailure { request, reason, .. }) => {
                assert_eq!(request, "x11-forwarding");
                assert!(reason.contains("not available"), "{reason}");
            }
            other => panic!("a display asked for was not refused: {other:?}"),
        }
    }
    let (text, _) = plain.exec_with_status(where_is_it).await.unwrap();
    assert!(!text.contains("/tmp/qssh-agent-"), "a socket was made without agent forwarding: {text}");
    let _ = plain.disconnect().await;
    assert_eq!(agent_connections.load(Ordering::SeqCst), 0);

    // 2. With -A: a command is told where the forwarded agent is. The
    //    socket is the account's alone, in a directory that is its alone.
    let mut client = login(port, &me.name, &known_hosts).await;
    client.enable_agent_forwarding().await.expect("agent forwarding could not be asked for");
    let (text, status) = client.exec_with_status(where_is_it).await.unwrap();
    assert_eq!(status, 0);
    let socket = text.trim().strip_prefix("socket=").unwrap().to_string();
    assert!(socket.starts_with("/tmp/qssh-agent-"), "a command is not told where the forwarded agent is: {text:?}");
    let socket_meta = std::fs::metadata(&socket).expect("the forwarded socket is not there");
    let dir_meta = std::fs::metadata(std::path::Path::new(&socket).parent().unwrap()).unwrap();
    assert_eq!((socket_meta.permissions().mode() & 0o777, socket_meta.uid()), (0o600, me.uid));
    assert_eq!((dir_meta.permissions().mode() & 0o777, dir_meta.uid()), (0o700, me.uid));

    // 3. While a command runs, what is said to the socket reaches our
    //    agent and its answers come back: one conversation, then eight at
    //    once with long lines, each with its own answer.
    let client_ref = &client;
    let command = async move {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        client_ref.exec_stream("sleep 6; echo ended", None, &mut out, &mut err).await.map(|status| (status, out))
    };
    let socket_for_talk = socket.clone();
    let talk = async move {
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(ask(&socket_for_talk, "hello agent").await, "agent: tnega olleh\n");
        let mut all = Vec::new();
        for n in 0..8u32 {
            let socket = socket_for_talk.clone();
            all.push(tokio::spawn(async move {
                let line: String = contents(200_000, n).iter().map(|b| (b'a' + b % 26) as char).collect();
                let turned: String = line.chars().rev().collect();
                ask(&socket, &line).await == format!("agent: {turned}\n")
            }));
        }
        for (n, one) in all.into_iter().enumerate() {
            assert!(one.await.unwrap(), "conversation {n} with the agent came back wrong");
        }
    };
    let (ran, ()) = tokio::time::timeout(Duration::from_secs(60), async { tokio::join!(command, talk) })
        .await
        .expect("the command beside the agent conversations never ended");
    //    And the command itself was not disturbed.
    let (status, out) = ran.expect("the command failed");
    assert_eq!((status, out.as_slice()), (0, &b"ended\n"[..]));
    assert_eq!(agent_connections.load(Ordering::SeqCst), 9);

    // 4. Our agent goes away (its socket's name no longer leads anywhere):
    //    a program that connects to the forwarded socket is told at once
    //    that nothing answers, and the session is not disturbed.
    std::env::set_var("QSSH_AUTH_SOCK", home.path().join("no-agent-here.sock"));
    let client_ref = &client;
    let command = async move {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        client_ref.exec_stream("sleep 3; echo again", None, &mut out, &mut err).await.map(|status| (status, out))
    };
    let socket_for_talk = socket.clone();
    let talk = async move {
        tokio::time::sleep(Duration::from_millis(500)).await;
        let started = std::time::Instant::now();
        assert_eq!(ask(&socket_for_talk, "anyone there").await, "", "something answered for an agent that is gone");
        assert!(started.elapsed() < Duration::from_secs(5), "the end came only after {:?}", started.elapsed());
    };
    let (ran, ()) = tokio::time::timeout(Duration::from_secs(60), async { tokio::join!(command, talk) })
        .await
        .expect("the command beside a refused agent channel never ended");
    let (status, out) = ran.expect("the command failed");
    assert_eq!((status, out.as_slice()), (0, &b"again\n"[..]));
    assert_eq!(agent_connections.load(Ordering::SeqCst), 9, "the agent that went away was reached");

    // 5. When the session ends, so does the socket.
    let _ = client.disconnect().await;
    let mut gone = false;
    for _ in 0..50 {
        if !std::path::Path::new(&socket).exists() {
            gone = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(gone, "the forwarded agent's socket outlived its session");
}
