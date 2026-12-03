//! A shell session against a real server started in this test, driven
//! through a pipe in place of the keyboard.
//!
//! Three things that were wrong until 0.6.0:
//! - when the remote shell exited, the client kept waiting for a key (the
//!   closed channel was not handled);
//! - the end of piped input ended the session at once, before the shell
//!   had printed anything;
//! - the shell's exit status was not sent, and what it printed last could
//!   be cut off.
//!
//! The client reads its identity from `$HOME`, which is process wide, so
//! this file holds a single test.

use base64::Engine;
use qssh::account::Account;
use qssh::certificate::{CertificateAuthority, CertificateOptions};
use qssh::crypto::PqKeyExchange;
use qssh::server::{QsshServer, QsshServerConfig};
use qssh::{HostKeyChecking, PqAlgorithm, QsshClient, QsshConfig};
use std::time::Duration;
use tokio::io::AsyncWriteExt;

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

#[tokio::test(flavor = "multi_thread")]
async fn a_shell_session_ends_with_the_shell_and_gives_its_status() {
    let home = tempfile::tempdir().unwrap();
    std::env::set_var("HOME", home.path());
    std::env::set_var("QSSH_AUDIT_LOG", home.path().join("audit.jsonl"));
    let me = Account::lookup(&whoami::username()).unwrap();

    let user_key = PqKeyExchange::new().unwrap();
    let mut ca = CertificateAuthority::new(PqAlgorithm::Falcon512).unwrap();
    let cert = ca
        .issue_user_certificate(
            user_key.falcon_pk.clone(),
            "shell-session-test".into(),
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
    let limit = Duration::from_secs(30);

    // 1. The keyboard stays open (nobody presses a key), the shell is told
    //    to exit: the session ends by itself, with the shell's status, and
    //    what the shell printed just before leaving is there.
    let client = login(port, &me.name, &known_hosts).await;
    let (mut keyboard, mut input) = tokio::io::duplex(4096);
    let mut shown = Vec::new();
    let typing = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(1500)).await;
        keyboard
            .write_all(b"printf 'last-words-%s\\n' $((40+2)); exit 5\n")
            .await
            .unwrap();
        // Hold the keyboard open well past the end of the session.
        tokio::time::sleep(Duration::from_secs(120)).await;
        drop(keyboard);
    });
    let started = std::time::Instant::now();
    let status = tokio::time::timeout(limit, client.shell_with_io(&mut input, &mut shown, false))
        .await
        .expect("the client was still waiting after the shell had exited")
        .expect("the session failed");
    let took = started.elapsed();
    typing.abort();
    // The exit was typed 1.5 s in. The session ends when the terminal says
    // the shell is gone, not after a fixed wait for its last output. This
    // holds the line on Linux, where the terminal stays silent while the
    // server keeps a copy of the shell's side open (measured on a server on
    // 2026-11-22: the full 1.5 s wait at every exit). On macOS the terminal
    // reports the end either way, so there this check passes with or
    // without the fix: it was tried.
    assert!(
        took < Duration::from_millis(1500 + 1200),
        "the session took {took:?} to end after an exit typed at 1.5 s"
    );
    let text = String::from_utf8_lossy(&shown);
    assert_eq!(status, 5, "the shell's exit status; it showed:\n{text}");
    assert!(text.contains("last-words-42"), "what the shell printed last is missing:\n{text}");
    drop(client);

    // 2. Piped input that ends: the shell still runs it and its output
    //    arrives, then the session ends because the shell's input ended.
    let client = login(port, &me.name, &known_hosts).await;
    let mut piped = std::io::Cursor::new(b"printf 'piped-%s\\n' $((6*7))\n".to_vec());
    let mut shown = Vec::new();
    let outcome = tokio::time::timeout(limit, client.shell_with_io(&mut piped, &mut shown, false)).await;
    let text = String::from_utf8_lossy(&shown).into_owned();
    let status = outcome
        .unwrap_or_else(|_| panic!("a session with piped input did not end; it showed:\n{text:?}"))
        .expect("the session failed");
    assert!(text.contains("piped-42"), "the output of the piped command is missing:\n{text}");
    assert_eq!(status, 0, "{text}");
    drop(client);

    // 2b. The input ends while a command is still running. A terminal has
    //     no "closed" state for its input: the end is said with a character
    //     (Ctrl-D), and that character only means "end" to a reader waiting
    //     at the start of a line. While a command runs the terminal is in
    //     its line mode; said once then, the end is lost on Linux (when the
    //     shell comes back to read, it finds a stray byte in its place), and
    //     the session never ended. The server now says it again until the
    //     shell leaves. On macOS the terminal keeps the first one, so there
    //     this step passes with or without the fix; on Linux it failed every
    //     time without it (tried in a container, 2026-12-03).
    let client = login(port, &me.name, &known_hosts).await;
    let (mut keyboard, mut input) = tokio::io::duplex(4096);
    let mut shown = Vec::new();
    let typing = tokio::spawn(async move {
        keyboard.write_all(b"sleep 3; printf 'after-the-%s\\n' wait\n").await.unwrap();
        // The command is running by now; the input ends under it.
        tokio::time::sleep(Duration::from_millis(1500)).await;
        drop(keyboard);
    });
    let outcome = tokio::time::timeout(limit, client.shell_with_io(&mut input, &mut shown, false)).await;
    typing.abort();
    let text = String::from_utf8_lossy(&shown).into_owned();
    let status = outcome
        .unwrap_or_else(|_| panic!("a session whose input ended during a command did not end; it showed:\n{text:?}"))
        .expect("the session failed");
    assert!(text.contains("after-the-wait"), "the output of the command is missing:\n{text}");
    assert_eq!(status, 0, "{text}");
    drop(client);

    // 3. Two connections of one account are two sessions. The first one
    //    ends; the second still has its own channels and their terminal
    //    settings. (The server's table was keyed by the login name: the end
    //    of the first connection removed the entry of both, and the second
    //    one's shell then got the server's default terminal type.)
    let mut first = login(port, &me.name, &known_hosts).await;
    let second = login(port, &me.name, &known_hosts).await;
    first.disconnect().await.unwrap();
    tokio::time::sleep(Duration::from_millis(700)).await;
    std::env::set_var("TERM", "vt100");
    let mut piped = std::io::Cursor::new(b"printf 'term-is-%s\\n' \"$TERM\"\n".to_vec());
    let mut shown = Vec::new();
    let outcome = tokio::time::timeout(limit, second.shell_with_io(&mut piped, &mut shown, false)).await;
    let text = String::from_utf8_lossy(&shown).into_owned();
    let status = outcome
        .unwrap_or_else(|_| panic!("the second connection's session did not end; it showed:\n{text:?}"))
        .expect("the second connection's session failed");
    assert!(
        text.contains("term-is-vt100"),
        "the second connection lost its terminal settings when the first one ended:\n{text}"
    );
    assert_eq!(status, 0, "{text}");
}
