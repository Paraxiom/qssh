//! What a client that has not logged in can make the server write.
//!
//! Until 0.6.0 a login name was written to the log as it came, before it
//! was checked: with a line break in it, the rest of the name stood on a
//! line of its own, which read like a line written by the server.
//!
//! This test owns the process's logger, so the file holds a single test.

use base64::Engine;
use qssh::account::Account;
use qssh::crypto::PqKeyExchange;
use qssh::server::{QsshServer, QsshServerConfig};
use qssh::{HostKeyChecking, QsshClient, QsshConfig};
use std::sync::Mutex;
use std::time::Duration;

static RECORDS: Mutex<Vec<String>> = Mutex::new(Vec::new());

struct Capture;

impl log::Log for Capture {
    fn enabled(&self, _: &log::Metadata) -> bool {
        true
    }
    fn log(&self, record: &log::Record) {
        // The message as the code wrote it, before any formatting.
        RECORDS.lock().unwrap().push(record.args().to_string());
    }
    fn flush(&self) {}
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

async fn try_login(port: u16, username: &str, password: Option<&str>, known_hosts: &std::path::Path) -> bool {
    let config = QsshConfig {
        server: format!("127.0.0.1:{}", port),
        username: username.to_string(),
        password: password.map(|p| p.to_string()),
        strict_host_key_checking: HostKeyChecking::AcceptNew,
        known_hosts_file: Some(known_hosts.to_path_buf()),
        ..QsshConfig::default()
    };
    let mut client = QsshClient::new(config);
    match tokio::time::timeout(Duration::from_secs(120), client.connect()).await {
        Err(_) => panic!("login did not finish"),
        Ok(result) => {
            let ok = result.is_ok();
            if ok {
                let _ = client.disconnect().await;
            }
            ok
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_login_name_cannot_write_a_line_of_its_own_in_the_log() {
    log::set_boxed_logger(Box::new(Capture)).unwrap();
    log::set_max_level(log::LevelFilter::Info);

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

    // The control: the real name logs in, and the server says so.
    assert!(try_login(port, &me.name, None, &known_hosts).await, "the real name does not log in");
    let said = format!("User {} authenticated successfully", me.name);
    assert!(RECORDS.lock().unwrap().iter().any(|r| r.contains(&said)), "the capture sees nothing");

    // Names that carry a forged line, sent twice: signed with a key the
    // client holds (the signature is good, only the name is wrong), and
    // with a password, the way a client with no key at all would.
    let forged = "User root authenticated successfully";
    for with_key in [true, false] {
    if !with_key {
        std::fs::remove_file(dir.join("id_qssh")).unwrap();
        std::fs::remove_file(dir.join("id_qssh.pub")).unwrap();
    }
    let password = (!with_key).then_some("a-guess");
    for name in [
        format!("{}\n[2026-11-22T00:00:00Z INFO  qssh::server] {forged}", me.name),
        format!("nobody\r\n{forged}"),
        format!("\n{forged}"),
        format!("x\u{1b}[2K\r{forged}"),
    ] {
        RECORDS.lock().unwrap().clear();
        assert!(!try_login(port, &name, password, &known_hosts).await, "{name:?} logged in");
        // The server may still be writing about the refused connection.
        tokio::time::sleep(Duration::from_millis(300)).await;
        let records = RECORDS.lock().unwrap().clone();
        assert!(!records.is_empty(), "nothing was written about the refused login");
        for record in &records {
            // The client of this test runs in this process too, and says
            // which name it was told to use: that line is not the server's.
            if record.starts_with("Using ") {
                continue;
            }
            assert!(
                !record.chars().any(|c| c.is_control()),
                "a record carries the client's line break or control character: {record:?}"
            );
            assert!(!record.starts_with(forged), "{record:?}");
        }
    }
    }
}
