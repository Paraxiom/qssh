//! Port forwarding against a real server started in this test.
//!
//! What was wrong until 0.6.0:
//! - the first direction of a forwarded connection to end closed the other:
//!   a program that sends, closes its sending half and waits for the answer
//!   never got the answer;
//! - the server reached a forward's target inside the session's message
//!   loop: while an address did not answer, nothing else of the session
//!   moved;
//! - forward channels drew their numbers at random below 65536;
//! - a forward could not be used while the session's shell was open: the
//!   shell's loop read the connection and dropped the requests;
//! - a listener asked of the server was on every address by default.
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
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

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

/// A service that speaks first and leaves: its greeting, then the end.
async fn start_greeter() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let _ = stream.write_all(b"greetings from the target\n").await;
                let _ = stream.shutdown().await;
            });
        }
    });
    addr
}

/// Send a request through `via`, close the sending half, and read the
/// answer to its end.
async fn try_exchange(via: SocketAddr, request: &[u8]) -> std::io::Result<Vec<u8>> {
    let work = async {
        let mut stream = TcpStream::connect(via).await?;
        stream.write_all(request).await?;
        stream.shutdown().await?;
        let mut answer = Vec::new();
        stream.read_to_end(&mut answer).await?;
        Ok(answer)
    };
    tokio::time::timeout(Duration::from_secs(40), work)
        .await
        .expect("no answer came back through the forward")
}

async fn exchange(via: SocketAddr, request: &[u8]) -> Vec<u8> {
    try_exchange(via, request).await.expect("the conversation through the forward broke")
}

#[tokio::test(flavor = "multi_thread")]
async fn forwards_carry_whole_conversations_in_both_directions() {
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
    let greeter = start_greeter().await;

    // ── A connection that only forwards ────────────────────────────────
    let mut client = login(port, &me.name, &known_hosts).await;
    let forwards = PortForwardManager::new(Arc::new(client.transport().unwrap().clone()));

    // The server listens for us (asked before anything reads the
    // connection: the request's answer is read in place).
    let remote_port = free_port();
    forwards
        .start_remote_forward(([127, 0, 0, 1], remote_port).into(), target.ip().to_string(), target.port())
        .await
        .expect("the server refused to listen");

    let local: SocketAddr = ([127, 0, 0, 1], free_port()).into();
    forwards.start_local_forward(local, target.ip().to_string(), target.port()).await.unwrap();
    let local_greeter: SocketAddr = ([127, 0, 0, 1], free_port()).into();
    forwards.start_local_forward(local_greeter, greeter.ip().to_string(), greeter.port()).await.unwrap();
    // A port where nothing listens, and an address that does not answer.
    let local_refused: SocketAddr = ([127, 0, 0, 1], free_port()).into();
    forwards.start_local_forward(local_refused, "127.0.0.1".into(), free_port()).await.unwrap();
    let local_silent: SocketAddr = ([127, 0, 0, 1], free_port()).into();
    forwards.start_local_forward(local_silent, "10.255.255.1".into(), 9).await.unwrap();

    client.set_remote_forward_state(forwards.remote_registry(), forwards.channel_router());
    let client = Arc::new(client);
    let reader = client.clone();
    let forward_loop = tokio::spawn(async move { reader.run_forward_loop().await });

    // 1. Through a local forward: 1 MB sent, the sending half closed, and
    //    the whole answer comes back.
    let request = contents(1024 * 1024 + 3, 1);
    let answer = exchange(local, &request).await;
    assert_eq!(answer.len(), request.len(), "the answer was cut: {} of {} bytes", answer.len(), request.len());
    assert!(answer == answer_to(&request), "the answer differs");

    // 2. A service that speaks first and leaves: its words arrive, then
    //    the end, without anything sent to it.
    let mut stream = TcpStream::connect(local_greeter).await.unwrap();
    let mut said = Vec::new();
    tokio::time::timeout(Duration::from_secs(20), stream.read_to_end(&mut said))
        .await
        .expect("the end of the greeter's words never came")
        .unwrap();
    assert_eq!(said, b"greetings from the target\n");

    // 3. Thirty conversations at once through the same forward, each with
    //    its own contents: none is mixed with another or lost.
    let mut all = Vec::new();
    for n in 0..30u32 {
        all.push(tokio::spawn(async move {
            let request = contents(20_000 + n as usize * 997, 100 + n);
            let answer = exchange(local, &request).await;
            answer == answer_to(&request)
        }));
    }
    for (n, one) in all.into_iter().enumerate() {
        assert!(one.await.unwrap(), "conversation {n} came back wrong");
    }

    // 4. A target that refuses: the connection made to the forward is
    //    closed, soon, instead of hanging.
    let started = std::time::Instant::now();
    // (Closed or reset: what was sent to it was never read.)
    let answer = try_exchange(local_refused, b"anyone?").await;
    assert!(answer.map(|a| a.is_empty()).unwrap_or(true), "an answer came from a target that refuses");
    assert!(started.elapsed() < Duration::from_secs(10), "a refused target took {:?} to be reported", started.elapsed());

    // 5. A target that does not answer holds up nobody else: while the
    //    server is still trying to reach it, a conversation through
    //    another forward goes through, and so does a command.
    let waiting = tokio::spawn(async move {
        let mut stream = TcpStream::connect(local_silent).await.unwrap();
        let mut nothing = Vec::new();
        let _ = stream.read_to_end(&mut nothing).await;
    });
    tokio::time::sleep(Duration::from_millis(500)).await;
    let started = std::time::Instant::now();
    let request = contents(50_000, 7);
    assert!(exchange(local, &request).await == answer_to(&request));
    assert!(
        started.elapsed() < Duration::from_secs(8),
        "a conversation waited {:?} behind a target that does not answer",
        started.elapsed()
    );
    waiting.abort();

    // 6. Through the listener the server opened for us, the other way
    //    round: the same whole conversation, and several at once.
    let via_server: SocketAddr = ([127, 0, 0, 1], remote_port).into();
    let request = contents(700_000, 9);
    let answer = exchange(via_server, &request).await;
    assert_eq!(answer.len(), request.len(), "the answer through the server's listener was cut");
    assert!(answer == answer_to(&request));
    let mut all = Vec::new();
    for n in 0..10u32 {
        all.push(tokio::spawn(async move {
            let request = contents(30_000 + n as usize * 1009, 200 + n);
            exchange(via_server, &request).await == answer_to(&request)
        }));
    }
    for (n, one) in all.into_iter().enumerate() {
        assert!(one.await.unwrap(), "conversation {n} through the server's listener came back wrong");
    }
    forward_loop.abort();

    // ── A forward used while the session's shell is open ───────────────
    let mut client = login(port, &me.name, &known_hosts).await;
    let forwards = PortForwardManager::new(Arc::new(client.transport().unwrap().clone()));
    let local: SocketAddr = ([127, 0, 0, 1], free_port()).into();
    forwards.start_local_forward(local, target.ip().to_string(), target.port()).await.unwrap();
    client.set_remote_forward_state(forwards.remote_registry(), forwards.channel_router());
    let client = Arc::new(client);

    let (mut keyboard, mut input) = tokio::io::duplex(4096);
    let in_shell = client.clone();
    let shell = tokio::spawn(async move {
        let (mut shown, mut apart) = (Vec::new(), Vec::new());
        let status = in_shell.shell_with_streams(&mut input, &mut shown, &mut apart, false).await;
        (status, shown)
    });
    tokio::time::sleep(Duration::from_millis(1500)).await;
    // The shell is open and idle. Now the forward is used, twice.
    for seed in [21u32, 22] {
        let request = contents(300_000, seed);
        let answer = exchange(local, &request).await;
        assert!(answer == answer_to(&request), "a forward used while the shell is open came back wrong");
    }
    // And the shell still works afterwards.
    keyboard.write_all(b"echo shell-still-$((40+2)); exit 3\n").await.unwrap();
    let (status, shown) = tokio::time::timeout(Duration::from_secs(30), shell)
        .await
        .expect("the shell did not end")
        .unwrap();
    let shown = String::from_utf8_lossy(&shown).into_owned();
    assert!(shown.contains("shell-still-42"), "{shown:?}");
    assert_eq!(status.unwrap(), 3);
}
