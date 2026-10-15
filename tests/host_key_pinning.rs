//! The client must authenticate the server: a server (or a man in the
//! middle) presenting a host key other than the one pinned in
//! `~/.qssh/known_hosts` must be refused before the client authenticates.
//!
//! This file drives the client through its default file locations under
//! `$HOME`, as the `qssh` binary does. `HOME` is process wide, so the file
//! holds a single test.

use base64::Engine;
use qssh::certificate::{CertificateAuthority, CertificateOptions};
use qssh::crypto::PqKeyExchange;
use qssh::handshake::{ClientHandshake, ServerHandshake};
use qssh::{PqAlgorithm, QsshConfig};
use tokio::net::{TcpListener, TcpStream};

#[tokio::test]
async fn client_refuses_a_server_whose_key_differs_from_known_hosts() {
    let home = tempfile::tempdir().unwrap();
    std::env::set_var("HOME", home.path());
    let user = whoami::username();
    let b64 = base64::engine::general_purpose::STANDARD;

    // The client can log in (certificate from a CA the server trusts), so a
    // refusal can only come from the host key check.
    let user_key = PqKeyExchange::new().unwrap();
    let mut ca = CertificateAuthority::new(PqAlgorithm::Falcon512).unwrap();
    let cert = ca
        .issue_user_certificate(
            user_key.falcon_pk.clone(),
            "pinning-test".into(),
            vec![user.clone()],
            CertificateOptions::default(),
        )
        .unwrap();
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
    std::fs::write(
        dir.join("id_qssh.pub"),
        format!("qssh-falcon512 {} t@h\n", b64.encode(&user_key.falcon_pk)),
    )
    .unwrap();
    std::fs::write(dir.join("id_qssh-cert"), bincode::serialize(&cert).unwrap()).unwrap();

    // The real server's host key is pinned for the address the client dials;
    // whoever answers there holds another key.
    let real_host_key = PqKeyExchange::new().unwrap();
    let impostor_host_key = PqKeyExchange::new().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let known_hosts = format!(
        "[127.0.0.1]:{} falcon512 {}\n",
        addr.port(),
        b64.encode(&real_host_key.falcon_pk)
    );
    std::fs::write(dir.join("known_hosts"), &known_hosts).unwrap();

    let trusted = vec![ca.public_key().clone()];
    let impostor = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        ServerHandshake::new(stream, impostor_host_key)
            .with_trusted_user_cas(trusted)
            .perform()
            .await
            .is_ok()
    });

    let config = QsshConfig {
        server: addr.to_string(),
        username: user.clone(),
        ..QsshConfig::default()
    };
    let client = tokio::spawn(async move {
        let stream = TcpStream::connect(addr).await.unwrap();
        ClientHandshake::new(&config, stream).perform().await.is_ok()
    });
    let client_ok = client.await.unwrap();
    let impostor_ok = impostor.await.unwrap();

    assert!(!client_ok, "client accepted a server whose host key is not the pinned one");
    assert!(!impostor_ok, "the impostor completed a login");
    assert_eq!(
        std::fs::read_to_string(dir.join("known_hosts")).unwrap(),
        known_hosts,
        "known_hosts must not change when a host key is refused"
    );
}

// ---------------------------------------------------------------------------
// Transcript binding and the unknown-host policy. These tests give the client
// its identity, certificate and known_hosts file explicitly, so they do not
// depend on `$HOME`.
// ---------------------------------------------------------------------------

use qssh::transport::Message;
use qssh::{HostKeyChecking, KexAlgorithm};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// A user the server lets in with a certificate, so that a refusal in these
/// tests can only come from the server authentication checks.
struct Login {
    key: PqKeyExchange,
    certificate: Vec<u8>,
    trusted_cas: Vec<qssh::certificate::PublicKey>,
}

fn login() -> Login {
    let key = PqKeyExchange::new().unwrap();
    let mut ca = CertificateAuthority::new(PqAlgorithm::Falcon512).unwrap();
    let cert = ca
        .issue_user_certificate(
            key.falcon_pk.clone(),
            "host-auth-test".into(),
            vec![whoami::username()],
            CertificateOptions::default(),
        )
        .unwrap();
    Login {
        key,
        certificate: bincode::serialize(&cert).unwrap(),
        trusted_cas: vec![ca.public_key().clone()],
    }
}

async fn read_frame(stream: &mut TcpStream) -> Option<Vec<u8>> {
    let mut len = [0u8; 4];
    stream.read_exact(&mut len).await.ok()?;
    let mut data = vec![0u8; u32::from_be_bytes(len) as usize];
    stream.read_exact(&mut data).await.ok()?;
    Some(data)
}

async fn write_frame(stream: &mut TcpStream, data: &[u8]) {
    stream.write_all(&(data.len() as u32).to_be_bytes()).await.unwrap();
    stream.write_all(data).await.unwrap();
    stream.flush().await.unwrap();
}

/// One login: client -> (optional relay that rewrites the ClientHello) ->
/// server holding `host_key`. Returns (client succeeded, server succeeded).
async fn connect(
    login: &Login,
    host_key: Arc<PqKeyExchange>,
    policy: HostKeyChecking,
    known_hosts: &Path,
    rewrite_hello: Option<fn(&mut qssh::transport::ClientHelloMessage)>,
) -> (bool, bool) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = listener.local_addr().unwrap();
    let trusted = login.trusted_cas.clone();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        ServerHandshake::new(stream, host_key)
            .with_trusted_user_cas(trusted)
            .perform()
            .await
            .is_ok()
    });

    // The client dials the relay when there is one. The known_hosts entry is
    // keyed by the address the client dials, so the relay is "the server" as
    // far as pinning goes: only the transcript binding can catch it.
    let dial_addr = match rewrite_hello {
        None => server_addr,
        Some(rewrite) => {
            let relay = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let relay_addr = relay.local_addr().unwrap();
            tokio::spawn(async move {
                let (mut client_side, _) = relay.accept().await.unwrap();
                let mut server_side = TcpStream::connect(server_addr).await.unwrap();
                let frame = match read_frame(&mut client_side).await {
                    Some(f) => f,
                    None => return,
                };
                let frame = match bincode::deserialize::<Message>(&frame).unwrap() {
                    Message::ClientHello(mut hello) => {
                        rewrite(&mut hello);
                        bincode::serialize(&Message::ClientHello(hello)).unwrap()
                    }
                    _ => frame,
                };
                write_frame(&mut server_side, &frame).await;
                let _ = tokio::io::copy_bidirectional(&mut client_side, &mut server_side).await;
            });
            relay_addr
        }
    };

    let config = QsshConfig {
        server: dial_addr.to_string(),
        username: whoami::username(),
        kex_algorithm: KexAlgorithm::MlKem1024,
        strict_host_key_checking: policy,
        known_hosts_file: Some(known_hosts.to_path_buf()),
        ..QsshConfig::default()
    };
    let (sk, pk, cert) = (
        login.key.falcon_sk.clone(),
        login.key.falcon_pk.clone(),
        login.certificate.clone(),
    );
    let client = tokio::spawn(async move {
        let stream = TcpStream::connect(dial_addr).await.unwrap();
        ClientHandshake::new(&config, stream)
            .with_identity(sk, pk)
            .with_certificate(Some(cert))
            .perform()
            .await
            .is_ok()
    });
    let client_ok = tokio::time::timeout(Duration::from_secs(180), client)
        .await
        .expect("client handshake did not finish")
        .unwrap();
    let server_ok = tokio::time::timeout(Duration::from_secs(180), server)
        .await
        .expect("server handshake did not finish")
        .unwrap();
    (client_ok, server_ok)
}

/// Pin `key` for every host (connections in these tests use fresh ports).
fn pin(known_hosts: &Path, key: &PqKeyExchange) {
    let b64 = base64::engine::general_purpose::STANDARD;
    std::fs::write(known_hosts, format!("* falcon512 {}\n", b64.encode(&key.falcon_pk))).unwrap();
}

/// An on-path attacker who removes ML-KEM-1024 from the client's offer,
/// relaying everything else to the real server, which holds the pinned host
/// key. With protocol 0.2 the session ID covered only the two randoms, so the
/// client accepted ML-KEM-768 and logged in; now the session ID hashes the
/// transcript, so the two ends derive different keys and the client refuses.
#[tokio::test]
async fn a_relay_that_edits_the_kex_offer_is_detected() {
    let dir = tempfile::tempdir().unwrap();
    let known_hosts = dir.path().join("known_hosts");
    let host_key = Arc::new(PqKeyExchange::new().unwrap());
    pin(&known_hosts, &host_key);
    let user = login();

    // Positive control: the same path without tampering logs in.
    let (client_ok, server_ok) =
        connect(&user, host_key.clone(), HostKeyChecking::Strict, &known_hosts, None).await;
    assert!(client_ok && server_ok, "control login failed: client {client_ok}, server {server_ok}");

    // A relay that changes nothing must also log in (the relay itself is fine).
    let (client_ok, server_ok) = connect(
        &user,
        host_key.clone(),
        HostKeyChecking::Strict,
        &known_hosts,
        Some(|_| {}),
    )
    .await;
    assert!(client_ok && server_ok, "pass-through relay broke the login");

    // Downgrade the offer to ML-KEM-768 only.
    let (client_ok, server_ok) = connect(
        &user,
        host_key.clone(),
        HostKeyChecking::Strict,
        &known_hosts,
        Some(|hello| hello.kex_algorithms.retain(|k| *k != KexAlgorithm::MlKem1024)),
    )
    .await;
    assert!(!client_ok, "client accepted a handshake whose ClientHello was modified in transit");
    assert!(!server_ok, "server completed a login over a modified handshake");

    // Changing the client random is caught the same way.
    let (client_ok, server_ok) = connect(
        &user,
        host_key,
        HostKeyChecking::Strict,
        &known_hosts,
        Some(|hello| hello.random[0] ^= 1),
    )
    .await;
    assert!(!client_ok && !server_ok, "a modified client random went unnoticed");
}

/// Strict: an unknown host is refused and nothing is pinned. AcceptNew: the
/// key is pinned on first use, used again silently, and another key for the
/// same host is then refused.
#[tokio::test]
async fn unknown_host_policy() {
    let dir = tempfile::tempdir().unwrap();
    let known_hosts = dir.path().join("known_hosts");
    let user = login();
    let host_key = Arc::new(PqKeyExchange::new().unwrap());

    let (client_ok, server_ok) =
        connect(&user, host_key.clone(), HostKeyChecking::Strict, &known_hosts, None).await;
    assert!(!client_ok && !server_ok, "Strict accepted a host key known_hosts does not list");
    let content = std::fs::read_to_string(&known_hosts).unwrap_or_default();
    assert!(
        content.lines().all(|l| l.trim().is_empty() || l.starts_with('#')),
        "Strict wrote to known_hosts: {content:?}"
    );

    let (client_ok, server_ok) =
        connect(&user, host_key.clone(), HostKeyChecking::AcceptNew, &known_hosts, None).await;
    assert!(client_ok && server_ok, "AcceptNew refused an unknown host");
    let pinned = std::fs::read_to_string(&known_hosts).unwrap();
    assert!(pinned.contains("falcon512 "), "AcceptNew pinned nothing: {pinned:?}");
    // Re-key the pin as a wildcard so the next connections (new ports) match it.
    pin(&known_hosts, &host_key);

    let (client_ok, server_ok) =
        connect(&user, host_key.clone(), HostKeyChecking::Strict, &known_hosts, None).await;
    assert!(client_ok && server_ok, "a pinned host was refused");

    let other = Arc::new(PqKeyExchange::new().unwrap());
    let (client_ok, server_ok) =
        connect(&user, other, HostKeyChecking::AcceptNew, &known_hosts, None).await;
    assert!(!client_ok && !server_ok, "AcceptNew accepted a changed host key");
}
