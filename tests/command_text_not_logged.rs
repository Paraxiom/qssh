//! What the server writes of a command a client runs.
//!
//! Until 0.7.0 the whole text of every command went into the server's log
//! and into its audit record. A command line can carry a secret (a token,
//! a password given as an argument), and those files are read by more
//! people than the account. Now, as with OpenSSH, the text is written only
//! at the debug level: the log says that a command ran and how long it is,
//! and the audit record adds its fingerprint.
//!
//! This test owns the process's logger, so the file holds a single test.

use base64::Engine;
use qssh::account::Account;
use qssh::crypto::PqKeyExchange;
use qssh::server::{QsshServer, QsshServerConfig};
use qssh::{HostKeyChecking, QsshClient, QsshConfig};
use std::sync::Mutex;
use std::time::Duration;

static RECORDS: Mutex<Vec<(log::Level, String)>> = Mutex::new(Vec::new());

struct Capture;

impl log::Log for Capture {
    fn enabled(&self, _: &log::Metadata) -> bool {
        true
    }
    fn log(&self, record: &log::Record) {
        RECORDS.lock().unwrap().push((record.level(), record.args().to_string()));
    }
    fn flush(&self) {}
}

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
async fn a_commands_text_is_written_only_at_the_debug_level() {
    log::set_logger(&Capture).unwrap();
    log::set_max_level(log::LevelFilter::Trace);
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


    let mut client = login(port, &me.name, &known_hosts).await;
    let secret = "t0ken-9f3a77c1-do-not-log";
    let command = format!("echo done; : --password={secret}");
    let (text, status) = client.exec_with_status(&command).await.unwrap();
    assert_eq!((text.as_str(), status), ("done\n", 0));
    let _ = client.disconnect().await;
    tokio::time::sleep(Duration::from_millis(300)).await;

    let records = RECORDS.lock().unwrap().clone();
    // 1. Nothing at the levels a server runs at holds the command's text.
    for (level, message) in &records {
        if *level <= log::Level::Info {
            assert!(!message.contains(secret), "the log holds a command's text at level {level}: {message}");
        }
    }
    // 2. The log still says that a command ran, and how long it is.
    let said = format!("a command of {} bytes", command.len());
    assert!(
        records.iter().any(|(level, m)| *level == log::Level::Info && m.contains(&said)),
        "the log does not say that a command ran"
    );
    // 3. Whoever asks for the debug level gets the text.
    assert!(
        records.iter().any(|(level, m)| *level == log::Level::Debug && m.contains(secret)),
        "the debug level does not show the command either"
    );
    // 4. The audit record: that a command ran, its fingerprint, not its text.
    let audit = std::fs::read_to_string(home.path().join("audit.jsonl")).unwrap();
    assert!(!audit.contains(secret), "the audit record holds a command's text");
    assert!(audit.contains(&said) && audit.contains("sha3-256 "), "the audit record does not describe the command");
}
