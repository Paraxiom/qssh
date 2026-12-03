//! Login with a password, against a real server started in this test.
//!
//! What was wrong until 0.7.0:
//! - no password was ever right: the server read the password file into
//!   one object and checked the password against another, empty one;
//! - behind that, `qssh-passwd -d` "deleted" a password by storing the
//!   empty password: the day the first fault was repaired, such an account
//!   would have opened to anyone;
//! - `qssh -P` did nothing for anyone who had a key: the key was tried
//!   instead, and one attempt is all a connection gets;
//! - the password file was written readable by everyone.
//!
//! The passwords are qssh's own (`qssh-passwd`), never the system's.
//!
//! The client reads its identity from `$HOME`, and the server its password
//! file from `QSSH_PASSWORD_FILE`: both are process wide, so this file
//! holds a single test.

use base64::Engine;
use qssh::account::Account;
use qssh::auth::{hash_password_argon2id, PasswordAuthManager};
use qssh::crypto::PqKeyExchange;
use qssh::server::{QsshServer, QsshServerConfig};
use qssh::{HostKeyChecking, QsshClient, QsshConfig};
use std::os::unix::fs::PermissionsExt;
use std::time::Duration;

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

async fn login(port: u16, username: &str, password: Option<&str>, known_hosts: &std::path::Path) -> Result<QsshClient, String> {
    let config = QsshConfig {
        server: format!("127.0.0.1:{}", port),
        username: username.to_string(),
        password: password.map(str::to_string),
        strict_host_key_checking: HostKeyChecking::AcceptNew,
        known_hosts_file: Some(known_hosts.to_path_buf()),
        ..QsshConfig::default()
    };
    let mut client = QsshClient::new(config);
    match tokio::time::timeout(Duration::from_secs(120), client.connect()).await {
        Ok(Ok(())) => Ok(client),
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => Err("the login never ended".into()),
    }
}

/// Log in and run a command: `Ok` with what it printed.
async fn logs_in(port: u16, username: &str, password: Option<&str>, known_hosts: &std::path::Path) -> Result<String, String> {
    let mut client = login(port, username, password, known_hosts).await?;
    let (text, status) = client.exec_with_status("echo inside").await.map_err(|e| e.to_string())?;
    let _ = client.disconnect().await;
    if status != 0 {
        return Err(format!("the command ended with {status}"));
    }
    Ok(text)
}

async fn start_server(configure: impl FnOnce(&mut QsshServerConfig)) -> u16 {
    let port = free_port();
    let mut config = QsshServerConfig::new(&format!("127.0.0.1:{}", port)).unwrap();
    configure(&mut config);
    let server = QsshServer::new(config);
    tokio::spawn(async move { server.start().await });
    tokio::time::sleep(Duration::from_millis(300)).await;
    port
}

#[tokio::test(flavor = "multi_thread")]
async fn an_account_logs_in_with_the_password_it_was_given_and_no_other() {
    let home = tempfile::tempdir().unwrap();
    std::env::set_var("HOME", home.path());
    std::env::set_var("QSSH_AUDIT_LOG", home.path().join("audit.jsonl"));
    let password_file = home.path().join("passwords");
    std::env::set_var("QSSH_PASSWORD_FILE", &password_file);
    // No key is authorized anywhere: whoever gets in got in by password.
    let auth_base = home.path().join("server-side");
    std::fs::create_dir_all(&auth_base).unwrap();
    std::env::set_var("QSSH_AUTH_PATH", &auth_base);
    let me = Account::lookup(&whoami::username()).unwrap();
    let known_hosts = home.path().join("known_hosts");
    let right = "correct horse battery staple";

    let port = start_server(|_| {}).await;

    // 1. No password file at all: nobody logs in with a password.
    assert!(logs_in(port, &me.name, Some(right), &known_hosts).await.is_err(), "a password was accepted with no password file");

    // 2. The account is given a password: it logs in with it, and a command
    //    runs. The file is its owner's alone.
    let store = PasswordAuthManager::new(password_file.clone());
    store.set_password(&me.name, right).await.unwrap();
    let mode = std::fs::metadata(&password_file).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "the password file can be read by others (mode {mode:o})");
    assert_eq!(
        logs_in(port, &me.name, Some(right), &known_hosts).await.as_deref(),
        Ok("inside\n"),
        "the right password was refused"
    );

    // 3. Any other password is refused: a wrong one, a near one, none.
    for wrong in ["wrong", "correct horse battery stapl", "correct horse battery staple ", ""] {
        assert!(
            logs_in(port, &me.name, Some(wrong), &known_hosts).await.is_err(),
            "the password {wrong:?} was accepted"
        );
    }

    // 4. Another account name with that password, and a name that is no
    //    account: refused.
    for name in ["root", "no-such-account-here", "../etc"] {
        if name == me.name {
            continue;
        }
        assert!(logs_in(port, name, Some(right), &known_hosts).await.is_err(), "{name} got in with another account's password");
    }

    // 5. An entry that holds the empty password (what `qssh-passwd -d`
    //    used to write): the empty password is still refused.
    let saved = std::fs::read_to_string(&password_file).unwrap();
    std::fs::write(&password_file, format!("{}:{}\n", me.name, hash_password_argon2id("").unwrap())).unwrap();
    assert!(
        logs_in(port, &me.name, Some(""), &known_hosts).await.is_err(),
        "an account whose entry holds the empty password is open to anyone"
    );
    std::fs::write(&password_file, &saved).unwrap();
    assert!(logs_in(port, &me.name, Some(right), &known_hosts).await.is_ok());

    // 6. A password file its group may write is not used at all.
    std::fs::set_permissions(&password_file, std::fs::Permissions::from_mode(0o620)).unwrap();
    assert!(
        logs_in(port, &me.name, Some(right), &known_hosts).await.is_err(),
        "a password file that others may write was trusted"
    );
    std::fs::set_permissions(&password_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(logs_in(port, &me.name, Some(right), &known_hosts).await.is_ok());

    // 7. With a key of ours on the client that the server does not know: a
    //    password asked for is what is used. (The key came first, and the
    //    login failed on it.)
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
    std::fs::write(dir.join("id_qssh.pub"), format!("qssh-falcon512 {} t@h\n", b64.encode(&user_key.falcon_pk))).unwrap();
    assert!(logs_in(port, &me.name, None, &known_hosts).await.is_err(), "a key the server does not know was accepted");
    assert_eq!(
        logs_in(port, &me.name, Some(right), &known_hosts).await.as_deref(),
        Ok("inside\n"),
        "with a key present, the password asked for was not used"
    );

    // 8. A server told to refuse passwords refuses the right one.
    let closed_port = start_server(|config| config.password_authentication = false).await;
    let closed_hosts = home.path().join("known_hosts_closed");
    assert!(
        logs_in(closed_port, &me.name, Some(right), &closed_hosts).await.is_err(),
        "a server with password login switched off accepted a password"
    );

    // 9. The password is taken away: the account no longer logs in, and
    //    its name is gone from the file. Taking it away twice changes nothing.
    let store = PasswordAuthManager::new(password_file.clone());
    store.load_passwords().await.unwrap();
    assert!(store.remove_password(&me.name).await.unwrap());
    assert!(!store.remove_password(&me.name).await.unwrap());
    assert!(!std::fs::read_to_string(&password_file).unwrap().contains(&me.name));
    for attempt in [right, ""] {
        assert!(
            logs_in(port, &me.name, Some(attempt), &known_hosts).await.is_err(),
            "after its password was taken away the account still logs in with {attempt:?}"
        );
    }
}
