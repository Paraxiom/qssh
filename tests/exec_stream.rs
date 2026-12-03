//! A command's streams over protocol 0.4, against a real server started in
//! this test: input passed through, output in chunks as it is produced,
//! error output apart, the exit status, and no limit of size or time.
//!
//! Until 0.6.0 a command got no input, its whole output went into one
//! message (refused above 1 MiB, and then nothing came back), its error
//! output was mixed into the rest, output was turned into text, and the
//! client gave up after 30 seconds. Each of those is a case below.
//!
//! The client reads its identity from `$HOME`, which is process wide, so
//! this file holds a single test.

use base64::Engine;
use qssh::account::Account;
use qssh::certificate::{CertificateAuthority, CertificateOptions};
use qssh::crypto::PqKeyExchange;
use qssh::server::{QsshServer, QsshServerConfig};
use qssh::{HostKeyChecking, PqAlgorithm, QsshClient, QsshConfig};
use std::time::{Duration, Instant};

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

/// A writer that keeps when each chunk arrived.
#[derive(Default)]
struct Timed {
    chunks: Vec<(Instant, Vec<u8>)>,
}

impl tokio::io::AsyncWrite for Timed {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        self.chunks.push((Instant::now(), buf.to_vec()));
        std::task::Poll::Ready(Ok(buf.len()))
    }
    fn poll_flush(self: std::pin::Pin<&mut Self>, _cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: std::pin::Pin<&mut Self>, _cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

/// Run `command` with `input` and return (standard output, error output,
/// exit status), within `limit`.
async fn run(client: &QsshClient, command: &str, input: Option<Vec<u8>>, limit: Duration) -> (Vec<u8>, Vec<u8>, u32) {
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let mut cursor = input.map(std::io::Cursor::new);
    let stdin = cursor.as_mut().map(|c| c as &mut (dyn tokio::io::AsyncRead + Unpin + Send));
    let status = tokio::time::timeout(limit, client.exec_stream(command, stdin, &mut out, &mut err))
        .await
        .unwrap_or_else(|_| panic!("{command:?} did not end within {limit:?}"))
        .unwrap_or_else(|e| panic!("{command:?} failed: {e}"));
    (out, err, status)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_command_has_its_three_streams_and_no_limit() {
    let home = tempfile::tempdir().unwrap();
    std::env::set_var("HOME", home.path());
    std::env::set_var("QSSH_AUDIT_LOG", home.path().join("audit.jsonl"));
    let me = Account::lookup(&whoami::username()).unwrap();

    // One identity, certified for this account by a CA the server trusts.
    let user_key = PqKeyExchange::new().unwrap();
    let mut ca = CertificateAuthority::new(PqAlgorithm::Falcon512).unwrap();
    let cert = ca
        .issue_user_certificate(
            user_key.falcon_pk.clone(),
            "exec-stream-test".into(),
            vec![me.name.clone()],
            CertificateOptions::default(),
        )
        .unwrap();
    let dir = home.path().join(".qssh");
    std::fs::create_dir_all(&dir).unwrap();
    let b64 = base64::engine::general_purpose::STANDARD;
    std::fs::write(
        dir.join("id_qssh"),
        format!(
            "-----BEGIN QSSH PRIVATE KEY-----\nAlgorithm: Falcon-512\n{}\n-----END QSSH PRIVATE KEY-----\n",
            b64.encode(&user_key.falcon_sk)
        ),
    )
    .unwrap();
    std::fs::write(dir.join("id_qssh.pub"), format!("qssh-falcon512 {} t@h\n", b64.encode(&user_key.falcon_pk))).unwrap();
    std::fs::write(dir.join("id_qssh-cert"), bincode::serialize(&cert).unwrap()).unwrap();
    let known_hosts = home.path().join("known_hosts");

    let port = free_port();
    let mut server_config = QsshServerConfig::new(&format!("127.0.0.1:{}", port)).unwrap();
    server_config.trusted_user_ca_keys = vec![ca.public_key().clone()];
    let server = QsshServer::new(server_config);
    let _server_task = tokio::spawn(async move { server.start().await });
    tokio::time::sleep(Duration::from_millis(300)).await;
    let client = login(port, &me.name, &known_hosts).await;
    let short = Duration::from_secs(60);

    // 5 MB of every byte value, in an order that is not text: far over the
    // old limit of one 1 MiB message, and nothing a text conversion keeps.
    let big: Vec<u8> = (0..5_000_000u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8).collect();
    let file = home.path().join("big.bin");
    std::fs::write(&file, &big).unwrap();

    // 1. Output: every byte, in order.
    let (out, err, status) = run(&client, &format!("cat '{}'", file.display()), None, short).await;
    assert_eq!(status, 0);
    assert!(err.is_empty(), "error output: {:?}", String::from_utf8_lossy(&err));
    assert_eq!(out.len(), big.len(), "bytes of output");
    assert!(out == big, "the output differs from the file");

    // 2. Input: every byte reaches the command, and its end is passed on
    //    (cat ends only when its input does).
    let (out, _, status) = run(&client, "cat", Some(big.clone()), short).await;
    assert_eq!(status, 0);
    assert!(out == big, "what came back through cat differs from what was sent");
    let copy = home.path().join("copy.bin");
    let (out, _, status) = run(&client, &format!("cat > '{}'; wc -c < '{}'", copy.display(), copy.display()), Some(big.clone()), short).await;
    assert_eq!(status, 0);
    assert_eq!(String::from_utf8_lossy(&out).trim(), "5000000");
    assert!(std::fs::read(&copy).unwrap() == big, "the file written through a command differs");

    // 3. No input given: the command sees the end of its input at once.
    let (out, _, status) = run(&client, "cat; echo end-of-input-seen", None, short).await;
    assert_eq!((String::from_utf8_lossy(&out).trim(), status), ("end-of-input-seen", 0));

    // 4. The two outputs stay apart, and the exit status is the command's.
    let (out, err, status) = run(&client, "printf to-out; printf to-err >&2; exit 7", None, short).await;
    assert_eq!(out, b"to-out");
    assert_eq!(err, b"to-err");
    assert_eq!(status, 7);
    let (out, err, status) = run(&client, "qssh-no-such-command-4f1a", None, short).await;
    assert!(out.is_empty());
    assert!(!err.is_empty(), "the shell's complaint goes to the error output");
    assert_eq!(status, 127);

    // 5. Output arrives while the command runs, not at its end.
    let (mut timed, mut err) = (Timed::default(), Vec::new());
    let started = Instant::now();
    let status = tokio::time::timeout(short, client.exec_stream("echo first; sleep 3; echo second", None, &mut timed, &mut err))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(status, 0);
    let all: Vec<u8> = timed.chunks.iter().flat_map(|(_, c)| c.clone()).collect();
    assert_eq!(all, b"first\nsecond\n");
    let first_at = timed.chunks.first().unwrap().0.duration_since(started);
    let last_at = timed.chunks.last().unwrap().0.duration_since(started);
    assert!(first_at < Duration::from_millis(1500), "the first line arrived after {first_at:?}");
    assert!(last_at >= Duration::from_millis(2500), "the last line arrived after {last_at:?}");

    // 6. The old way to call still gives both outputs, as text.
    let (text, status) = client.exec_with_status("printf to-out; printf to-err >&2; exit 3").await.unwrap();
    assert!(text.contains("to-out") && text.contains("to-err"), "{text:?}");
    assert_eq!(status, 3);

    // 7. A command longer than the old 30 seconds.
    let (out, _, status) = run(&client, "sleep 32; echo after-32-seconds", None, Duration::from_secs(60)).await;
    assert_eq!((String::from_utf8_lossy(&out).trim(), status), ("after-32-seconds", 0));

    // 8. Several commands on one connection, one after another: the same
    //    channel machinery serves each.
    for i in 0..5 {
        let (out, _, status) = run(&client, &format!("echo run-{i}"), None, short).await;
        assert_eq!((String::from_utf8_lossy(&out).trim().to_string(), status), (format!("run-{i}"), 0));
    }
}
