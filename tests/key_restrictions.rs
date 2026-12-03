//! What a key's line in `authorized_keys` restricts is enforced, against a
//! real server started in this test.
//!
//! Until 0.6.0 the restrictions were read and enforced by nothing: a key
//! with `command="..."`, `from=`, `no-pty` or `no-port-forwarding` in front
//! had full access. Each case below rewrites the one key's line, logs in,
//! and asks for what the line forbids; each refusal has its control with
//! the plain key, so that a refusal is known to come from the restriction.
//!
//! The client reads its identity from `$HOME`, which is process wide, so
//! this file holds a single test.

use base64::Engine;
use qssh::account::Account;
use qssh::crypto::PqKeyExchange;
use qssh::server::{QsshServer, QsshServerConfig};
use qssh::transport::{
    ChannelMessage, ChannelType, GlobalRequestMessage, GlobalRequestType, Message, Transport,
};
use qssh::{HostKeyChecking, QsshClient, QsshConfig};
use std::time::Duration;
use tokio::io::AsyncWriteExt;

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

async fn try_login(port: u16, username: &str, known_hosts: &std::path::Path) -> Result<QsshClient, String> {
    let config = QsshConfig {
        server: format!("127.0.0.1:{}", port),
        username: username.to_string(),
        strict_host_key_checking: HostKeyChecking::AcceptNew,
        known_hosts_file: Some(known_hosts.to_path_buf()),
        ..QsshConfig::default()
    };
    let mut client = QsshClient::new(config);
    match tokio::time::timeout(Duration::from_secs(120), client.connect()).await {
        Err(_) => panic!("login did not finish"),
        Ok(Ok(())) => Ok(client),
        Ok(Err(e)) => Err(e.to_string()),
    }
}

/// The next message from the server that `wanted` picks, within 15 s.
async fn next<T>(transport: &Transport, what: &str, mut wanted: impl FnMut(&Message) -> Option<T>) -> T {
    let reading = async {
        loop {
            let msg = transport.receive_message::<Message>().await.expect("the connection ended");
            if let Some(found) = wanted(&msg) {
                return found;
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(15), reading)
        .await
        .unwrap_or_else(|_| panic!("no answer from the server: {what}"))
}

/// Open a session channel by hand and return the transport to speak on.
async fn open_session(client: &QsshClient, channel_id: u32) -> Transport {
    let transport = client.transport().expect("connected").clone();
    transport
        .send_message(&Message::Channel(ChannelMessage::Open {
            channel_id,
            channel_type: ChannelType::Session,
            window_size: 1 << 20,
            max_packet_size: 32768,
        }))
        .await
        .unwrap();
    next(&transport, "session accept", |m| {
        matches!(m, Message::Channel(ChannelMessage::Accept { channel_id: c, .. }) if *c == channel_id).then_some(())
    })
    .await;
    transport
}

/// Ask for a forward to `target` on a new channel: `true` when the server
/// accepted it, `false` when it closed the channel.
async fn direct_forward_accepted(transport: &Transport, channel_id: u32, target: std::net::SocketAddr) -> bool {
    transport
        .send_message(&Message::Channel(ChannelMessage::Open {
            channel_id,
            channel_type: ChannelType::DirectTcpip {
                host: target.ip().to_string(),
                port: target.port(),
                originator_host: "127.0.0.1".into(),
                originator_port: 1,
            },
            window_size: 1 << 20,
            max_packet_size: 32768,
        }))
        .await
        .unwrap();
    next(transport, "answer to a forward", |m| match m {
        Message::Channel(ChannelMessage::Accept { channel_id: c, .. }) if *c == channel_id => Some(true),
        Message::Channel(ChannelMessage::Close { channel_id: c }) if *c == channel_id => Some(false),
        _ => None,
    })
    .await
}

/// Ask the server to listen on a port of its own choice: accepted or not.
async fn remote_forward_accepted(transport: &Transport) -> bool {
    transport
        .send_message(&Message::GlobalRequest(GlobalRequestMessage {
            request_type: GlobalRequestType::TcpipForward { bind_host: "127.0.0.1".into(), bind_port: 0 },
            want_reply: true,
        }))
        .await
        .unwrap();
    next(transport, "answer to a remote forward", |m| match m {
        Message::GlobalRequestSuccess(_) => Some(true),
        Message::GlobalRequestFailure => Some(false),
        _ => None,
    })
    .await
}

/// The refusal the server sends for a request on a channel: (what, why).
async fn refusal(transport: &Transport, channel_id: u32) -> (String, String) {
    next(transport, "a refusal", |m| match m {
        Message::Channel(ChannelMessage::RequestFailure { channel_id: c, request, reason }) if *c == channel_id => {
            Some((request.clone(), reason.clone()))
        }
        _ => None,
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_restricted_key_gets_what_its_line_allows_and_nothing_more() {
    let home = tempfile::tempdir().unwrap();
    std::env::set_var("HOME", home.path());
    std::env::set_var("QSSH_AUDIT_LOG", home.path().join("audit.jsonl"));
    let me = Account::lookup(&whoami::username()).unwrap();

    // The client's key, and the server's key file for this account.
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
    std::env::set_var("QSSH_AUTH_PATH", &auth_base);
    let set_line = |restrictions: &str| {
        let line = if restrictions.is_empty() {
            format!("qssh-falcon512 {public} t@h\n")
        } else {
            format!("{restrictions} qssh-falcon512 {public} t@h\n")
        };
        std::fs::write(&key_file, line).unwrap();
    };

    let port = free_port();
    let server = QsshServer::new(QsshServerConfig::new(&format!("127.0.0.1:{}", port)).unwrap());
    let _server_task = tokio::spawn(async move { server.start().await });
    tokio::time::sleep(Duration::from_millis(300)).await;
    let limit = Duration::from_secs(30);

    // Something to forward to: it counts the connections it receives.
    let target = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target.local_addr().unwrap();
    let reached = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let reached_count = reached.clone();
    tokio::spawn(async move {
        while target.accept().await.is_ok() {
            reached_count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    });
    let reached_now = || reached.load(std::sync::atomic::Ordering::SeqCst);

    // 0. The plain key, as the control for everything below: a command
    //    runs as asked, a forward is accepted and reaches its target, the
    //    server listens when asked.
    set_line("");
    let mut client = try_login(port, &me.name, &known_hosts).await.expect("the plain key logs in");
    let (out, status) = client.exec_with_status("echo plain-$((40+2))").await.unwrap();
    assert_eq!((out.as_str(), status), ("plain-42\n", 0));
    let transport = client.transport().unwrap().clone();
    assert!(direct_forward_accepted(&transport, 50, target_addr).await, "the plain key may forward");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(reached_now(), 1, "the plain key's forward reaches its target");
    assert!(remote_forward_accepted(&transport).await, "the plain key may ask the server to listen");
    client.disconnect().await.unwrap();

    // 1. A forced command: whatever is asked, it runs, with what was asked
    //    in its environment, its input and its exit status. What was asked
    //    does not run.
    let marker = home.path().join("must-not-exist");
    // (Quoted inside the line: the account's shell may be one that reads
    // square brackets as a file pattern.)
    set_line(r#"command="echo forced; echo \"asked=[$QSSH_ORIGINAL_COMMAND]\"; echo \"same=[$SSH_ORIGINAL_COMMAND]\"; cat; exit 6""#);
    let mut client = try_login(port, &me.name, &known_hosts).await.expect("the key with a command logs in");
    let asked = format!("touch {}", marker.display());
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let mut input: &[u8] = b"piped-in\n";
    let status = tokio::time::timeout(limit, client.exec_stream(&asked, Some(&mut input), &mut out, &mut err))
        .await
        .expect("the forced command did not end")
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&out),
        format!("forced\nasked=[{asked}]\nsame=[{asked}]\npiped-in\n")
    );
    assert_eq!(status, 6);
    assert!(!marker.exists(), "what was asked ran in spite of the forced command");

    //    A shell asked with that key runs the forced command too (here on a
    //    terminal, which the line does not forbid): what is typed is its
    //    input, not commands.
    let (mut keyboard, mut input) = tokio::io::duplex(4096);
    let typed = format!("touch {}\n", marker.display());
    let typing = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(1200)).await;
        keyboard.write_all(typed.as_bytes()).await.unwrap();
        tokio::time::sleep(Duration::from_millis(500)).await;
        drop(keyboard); // the end of input: Ctrl-D on the terminal, cat ends
    });
    let (mut shown, mut apart) = (Vec::new(), Vec::new());
    let status = tokio::time::timeout(limit, client.shell_with_streams(&mut input, &mut shown, &mut apart, false))
        .await
        .expect("the forced command on a terminal did not end")
        .unwrap();
    typing.await.unwrap();
    let shown = String::from_utf8_lossy(&shown).into_owned();
    assert!(shown.contains("forced") && shown.contains("asked=[]"), "{shown:?}");
    assert_eq!(status, 6, "{shown:?}");
    assert!(!marker.exists(), "what was typed ran as a command in spite of the forced command");
    // The server ends the connection with a session on a terminal, so the
    // goodbye may find it already closed.
    let _ = client.disconnect().await;

    //    And no file transfer around it.
    let mut client = try_login(port, &me.name, &known_hosts).await.unwrap();
    let transport = open_session(&client, 7).await;
    transport
        .send_message(&Message::Channel(ChannelMessage::SubsystemRequest { channel_id: 7, subsystem: "sftp".into() }))
        .await
        .unwrap();
    let answer = next(&transport, "answer to sftp", |m| match m {
        Message::Channel(ChannelMessage::Data { channel_id: 7, data }) => Some(String::from_utf8_lossy(data).into_owned()),
        _ => None,
    })
    .await;
    assert!(answer.contains("this key runs one command only"), "{answer:?}");
    client.disconnect().await.unwrap();

    // 2. No terminal: the request for one is refused and said so; the shell
    //    runs on pipes, with its error output apart and its exit status.
    set_line("no-pty");
    let mut client = try_login(port, &me.name, &known_hosts).await.expect("the key without a terminal logs in");
    let mut input: &[u8] = b"echo out-$((40+2)); echo err-text >&2; if [ -t 0 ]; then echo HAS-A-TERMINAL; else echo no-terminal; fi; exit 4\n";
    let (mut shown, mut apart) = (Vec::new(), Vec::new());
    let status = tokio::time::timeout(limit, client.shell_with_streams(&mut input, &mut shown, &mut apart, false))
        .await
        .expect("the shell without a terminal did not end")
        .unwrap();
    let (shown, apart) = (String::from_utf8_lossy(&shown).into_owned(), String::from_utf8_lossy(&apart).into_owned());
    assert_eq!(shown, "out-42\nno-terminal\n");
    assert!(apart.contains("err-text"), "{apart:?}");
    assert!(apart.contains("qssh: the server refused: this key may not have a terminal"), "{apart:?}");
    assert_eq!(status, 4);
    client.disconnect().await.unwrap();

    //    The end of input alone ends that shell.
    let mut client = try_login(port, &me.name, &known_hosts).await.unwrap();
    let mut input: &[u8] = b"echo before-the-end\n";
    let (mut shown, mut apart) = (Vec::new(), Vec::new());
    let status = tokio::time::timeout(limit, client.shell_with_streams(&mut input, &mut shown, &mut apart, false))
        .await
        .expect("the end of input did not end the shell without a terminal")
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&shown), "before-the-end\n");
    assert_eq!(status, 0);
    //    With that key forwarding is still allowed: the line does not forbid it.
    let transport = client.transport().unwrap().clone();
    let before = reached_now();
    assert!(direct_forward_accepted(&transport, 51, target_addr).await);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(reached_now(), before + 1);
    client.disconnect().await.unwrap();

    // 3. `restrict`: no terminal, no forwarding in either direction, no
    //    agent, no display. Commands still run.
    set_line("restrict");
    let mut client = try_login(port, &me.name, &known_hosts).await.expect("the restricted key logs in");
    let (out, status) = client.exec_with_status("echo still-$((1+1))").await.unwrap();
    assert_eq!((out.as_str(), status), ("still-2\n", 0));
    let transport = open_session(&client, 9).await;
    let before = reached_now();
    assert!(!direct_forward_accepted(&transport, 52, target_addr).await, "a forward was accepted under restrict");
    transport
        .send_message(&Message::Channel(ChannelMessage::ForwardRequest {
            channel_id: 53,
            remote_host: target_addr.ip().to_string(),
            remote_port: target_addr.port(),
        }))
        .await
        .unwrap();
    next(&transport, "the close of a refused forward request", |m| {
        matches!(m, Message::Channel(ChannelMessage::Close { channel_id: 53 })).then_some(())
    })
    .await;
    assert!(!remote_forward_accepted(&transport).await, "the server listened under restrict");
    transport
        .send_message(&Message::Channel(ChannelMessage::PtyRequest {
            channel_id: 9,
            term: "vt100".into(),
            width_chars: 80,
            height_chars: 24,
            width_pixels: 0,
            height_pixels: 0,
            modes: vec![],
        }))
        .await
        .unwrap();
    assert_eq!(refusal(&transport, 9).await.0, "pty");
    transport
        .send_message(&Message::Channel(ChannelMessage::AgentForwardRequest { channel_id: 9 }))
        .await
        .unwrap();
    assert_eq!(refusal(&transport, 9).await.0, "agent-forwarding");
    transport
        .send_message(&Message::Channel(ChannelMessage::X11Request {
            channel_id: 9,
            single_connection: false,
            auth_protocol: "MIT-MAGIC-COOKIE-1".into(),
            auth_cookie: "00".into(),
            screen_number: 0,
        }))
        .await
        .unwrap();
    assert_eq!(refusal(&transport, 9).await.0, "x11-forwarding");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(reached_now(), before, "a refused forward reached its target");
    client.disconnect().await.unwrap();

    //    One thing switched back on after `restrict`.
    set_line("restrict,port-forwarding");
    let mut client = try_login(port, &me.name, &known_hosts).await.unwrap();
    let transport = client.transport().unwrap().clone();
    assert!(direct_forward_accepted(&transport, 54, target_addr).await, "port-forwarding after restrict");
    client.disconnect().await.unwrap();

    // 4. `from=`: the key is good from the listed addresses only. This
    //    test's client comes from 127.0.0.1.
    set_line(r#"from="10.9.9.9,192.168.1.0/24""#);
    let refused = try_login(port, &me.name, &known_hosts).await;
    assert!(refused.is_err(), "the key was accepted from an address its line does not list");
    set_line(r#"from="127.0.0.0/8,!127.0.0.1""#);
    assert!(try_login(port, &me.name, &known_hosts).await.is_err(), "an excluded address was accepted");
    set_line(r#"from="10.9.9.9,127.0.0.1",no-pty"#);
    let mut client = try_login(port, &me.name, &known_hosts).await.expect("the key logs in from a listed address");
    let (out, _) = client.exec_with_status("echo from-ok").await.unwrap();
    assert_eq!(out, "from-ok\n");
    client.disconnect().await.unwrap();

    // 5. A restriction qsshd does not enforce: the key is not let in at
    //    all, rather than let in without it.
    for line in [r#"environment="PATH=/tmp""#, r#"permitopen="127.0.0.1:1""#, "no-pty,made-up-word"] {
        set_line(line);
        assert!(
            try_login(port, &me.name, &known_hosts).await.is_err(),
            "a key whose line says {line} was let in"
        );
    }
    //    The same key, its line plain again, logs in: the refusals above
    //    came from the lines.
    set_line("");
    let mut client = try_login(port, &me.name, &known_hosts).await.expect("the plain key logs in again");
    client.disconnect().await.unwrap();
}
