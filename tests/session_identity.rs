//! Sessions run with the identity of the account that logged in, never with
//! the daemon's (CBOM finding 3). In 0.5.0 qsshd started every command with
//! its own identity, so any login, under any name, ran as the daemon: root in
//! the packaged service.
//!
//! These tests run without root. They check that:
//! - a command runs as the logged-in account, with its home directory;
//! - a daemon that is not root refuses a login for another account (here
//!   `root`) even with valid credentials, instead of running it as itself;
//! - a login name that is not a local account is refused.
//!
//! The switch from root to another account (setgroups, setgid, setuid in the
//! child) can only run as root; `account::tests` has a test for it that is
//! skipped otherwise.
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

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

async fn login(port: u16, username: &str, known_hosts: &std::path::Path) -> qssh::Result<QsshClient> {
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
        .expect("login did not finish")?;
    Ok(client)
}

#[tokio::test(flavor = "multi_thread")]
async fn sessions_run_as_the_logged_in_account() {
    let home = tempfile::tempdir().unwrap();
    std::env::set_var("HOME", home.path());
    std::env::set_var("QSSH_AUDIT_LOG", home.path().join("audit.jsonl"));
    let me = Account::lookup(&whoami::username()).unwrap();
    let daemon_is_root = unsafe { libc::geteuid() } == 0;

    // One identity, certified for this account and for root by a CA the
    // server trusts: the credentials are valid for both names.
    let user_key = PqKeyExchange::new().unwrap();
    let mut ca = CertificateAuthority::new(PqAlgorithm::Falcon512).unwrap();
    let cert = ca
        .issue_user_certificate(
            user_key.falcon_pk.clone(),
            "session-identity-test".into(),
            vec![me.name.clone(), "root".into(), "qssh-no-such-account-7f3a".into()],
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
    std::fs::write(
        dir.join("id_qssh.pub"),
        format!("qssh-falcon512 {} t@h\n", b64.encode(&user_key.falcon_pk)),
    )
    .unwrap();
    std::fs::write(dir.join("id_qssh-cert"), bincode::serialize(&cert).unwrap()).unwrap();
    let known_hosts = home.path().join("known_hosts");

    let port = free_port();
    let mut server_config = QsshServerConfig::new(&format!("127.0.0.1:{}", port)).unwrap();
    server_config.trusted_user_ca_keys = vec![ca.public_key().clone()];
    let server = QsshServer::new(server_config);
    let server_task = tokio::spawn(async move { server.start().await });
    tokio::time::sleep(Duration::from_millis(300)).await;

    // This account: commands run with its uid and its home directory.
    let client = login(port, &me.name, &known_hosts)
        .await
        .expect("login as the current account failed");
    let (uid, status) = client.exec_with_status("id -u").await.unwrap();
    assert_eq!(status, 0);
    assert_eq!(uid.trim(), me.uid.to_string());
    let (home_seen, _) = client.exec_with_status("printf %s \"$HOME\"").await.unwrap();
    assert_eq!(std::path::PathBuf::from(home_seen.trim()), me.home);
    drop(client);

    // A name the user database does not know is refused.
    assert!(
        login(port, "qssh-no-such-account-7f3a", &known_hosts).await.is_err(),
        "a login name that is not a local account was accepted"
    );

    // Another account, with valid credentials for it: a daemon that is not
    // root cannot become root, so it must refuse rather than run the session
    // as itself (0.5.0 did).
    if !daemon_is_root {
        let result = login(port, "root", &known_hosts).await;
        if let Ok(client) = result {
            let (uid, _) = client.exec_with_status("id -u").await.unwrap_or_default();
            panic!(
                "a non-root daemon accepted a login as root; commands ran as uid {}",
                uid.trim()
            );
        }
    }

    server_task.abort();
}
