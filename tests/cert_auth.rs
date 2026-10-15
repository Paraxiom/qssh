//! Certificate login: qsshd must accept a certificate only when it is signed
//! by a certificate authority the administrator configured, and only for the
//! principals the certificate names.
//!
//! These tests run a real client and server handshake over loopback TCP.

use base64::Engine;
use qssh::certificate::{CertificateAuthority, CertificateOptions, PublicKey, SshCertificate};
use qssh::crypto::PqKeyExchange;
use qssh::handshake::{ClientHandshake, ServerHandshake};
use qssh::{HostKeyChecking, PqAlgorithm, QsshConfig};
use std::path::Path;
use std::sync::Arc;
use tokio::net::{TcpListener, TcpStream};

/// The account the test logs in as. It must exist on the machine running the
/// tests, so we use the account running them.
fn local_user() -> String {
    whoami::username()
}

/// Write a client identity (Falcon-512) and an optional certificate where the
/// client looks for them: `$HOME/.qssh/id_qssh{,.pub,-cert}`.
fn write_client_files(home: &Path, key: &PqKeyExchange, cert: Option<&SshCertificate>) {
    let dir = home.join(".qssh");
    std::fs::create_dir_all(&dir).unwrap();
    let b64 = base64::engine::general_purpose::STANDARD;
    let pem = format!(
        "-----BEGIN QSSH PRIVATE KEY-----\nAlgorithm: Falcon-512\n{}\n-----END QSSH PRIVATE KEY-----\n",
        b64.encode(&key.falcon_sk)
    );
    std::fs::write(dir.join("id_qssh"), pem).unwrap();
    std::fs::write(
        dir.join("id_qssh.pub"),
        format!("qssh-falcon512 {} test@host\n", b64.encode(&key.falcon_pk)),
    )
    .unwrap();
    let cert_path = dir.join("id_qssh-cert");
    match cert {
        Some(c) => std::fs::write(cert_path, bincode::serialize(c).unwrap()).unwrap(),
        None => {
            let _ = std::fs::remove_file(cert_path);
        }
    }
}

/// Run one login attempt against a server trusting `trusted_cas`. Returns
/// whether the server accepted it. Every server in this file uses the same
/// host key, which the client pins on first use.
async fn server_accepts_login(
    username: &str,
    trusted_cas: Vec<PublicKey>,
    host_key: Arc<PqKeyExchange>,
    home: &Path,
) -> bool {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let handshake = ServerHandshake::new(stream, host_key).with_trusted_user_cas(trusted_cas);
        handshake.perform().await.is_ok()
    });

    let config = QsshConfig {
        server: addr.to_string(),
        username: username.to_string(),
        strict_host_key_checking: HostKeyChecking::AcceptNew,
        known_hosts_file: Some(home.join("known_hosts")),
        ..QsshConfig::default()
    };
    // Spawned so the handshake future lives on the heap, not on the test
    // thread's stack (debug builds of the PQ crates use a lot of it).
    let client = tokio::spawn(async move {
        let stream = TcpStream::connect(addr).await.unwrap();
        ClientHandshake::new(&config, stream).perform().await
    });
    let client_result = client.await.unwrap();
    let server_ok = server.await.unwrap();
    assert_eq!(
        server_ok,
        client_result.is_ok(),
        "client and server disagree on the login outcome"
    );
    server_ok
}

fn issue(ca: &mut CertificateAuthority, key: &PqKeyExchange, principals: Vec<String>) -> SshCertificate {
    ca.issue_user_certificate(
        key.falcon_pk.clone(),
        "test".into(),
        principals,
        CertificateOptions::default(),
    )
    .unwrap()
}

/// One test function, because the client reads its files from `$HOME` and
/// `HOME` is process wide.
#[tokio::test]
async fn certificate_login_requires_a_configured_ca() {
    let home = tempfile::tempdir().unwrap();
    std::env::set_var("HOME", home.path());
    let user = local_user();
    let user_key = PqKeyExchange::new().unwrap();
    let host_key = Arc::new(PqKeyExchange::new().unwrap());
    let h = home.path();

    let mut trusted_ca = CertificateAuthority::new(PqAlgorithm::Falcon512).unwrap();
    let trusted = vec![trusted_ca.public_key().clone()];
    let mut forged_ca = CertificateAuthority::new(PqAlgorithm::Falcon512).unwrap();

    // Positive control: a certificate from the configured CA logs in.
    let good = issue(&mut trusted_ca, &user_key, vec![user.clone()]);
    write_client_files(home.path(), &user_key, Some(&good));
    assert!(
        server_accepts_login(&user, trusted.clone(), host_key.clone(), h).await,
        "a certificate from the configured CA, naming the user, must log in"
    );

    // No CA configured: certificate login is off, even for that certificate.
    assert!(
        !server_accepts_login(&user, Vec::new(), host_key.clone(), h).await,
        "with no trusted CA configured, certificate login must be refused"
    );

    // An attacker makes their own CA and certifies their own key for `user`.
    let attacker_key = PqKeyExchange::new().unwrap();
    let forged = issue(&mut forged_ca, &attacker_key, vec![user.clone()]);
    write_client_files(home.path(), &attacker_key, Some(&forged));
    assert!(
        !server_accepts_login(&user, Vec::new(), host_key.clone(), h).await,
        "a certificate signed by an unconfigured CA must not log in (no CA configured)"
    );
    assert!(
        !server_accepts_login(&user, trusted.clone(), host_key.clone(), h).await,
        "a certificate signed by an unconfigured CA must not log in (another CA configured)"
    );

    // The forged certificate claims the trusted CA's fingerprint (the case
    // where the forger also re-signs over the copied fingerprint is covered by
    // the unit tests in src/certificate.rs, which can reach the signer).
    let mut spoofed = issue(&mut forged_ca, &attacker_key, vec![user.clone()]);
    spoofed.signature_key.fingerprint = trusted_ca.public_key().fingerprint.clone();
    write_client_files(home.path(), &attacker_key, Some(&spoofed));
    assert!(
        !server_accepts_login(&user, trusted.clone(), host_key.clone(), h).await,
        "copying the trusted CA's fingerprint must not make a forged CA trusted"
    );

    // A certificate with no principals must match nobody, even from the
    // configured CA.
    let empty = issue(&mut trusted_ca, &user_key, vec![]);
    write_client_files(home.path(), &user_key, Some(&empty));
    assert!(
        !server_accepts_login(&user, trusted.clone(), host_key.clone(), h).await,
        "a certificate with an empty principal list must not log in"
    );

    // A valid certificate for another principal does not log in as `user`.
    let other = issue(&mut trusted_ca, &user_key, vec![format!("{}-not", user)]);
    write_client_files(home.path(), &user_key, Some(&other));
    assert!(
        !server_accepts_login(&user, trusted.clone(), host_key.clone(), h).await,
        "a certificate for another principal must not log in"
    );

    // A valid certificate presented with someone else's key: the session
    // signature does not verify.
    write_client_files(home.path(), &attacker_key, Some(&good));
    assert!(
        !server_accepts_login(&user, trusted, host_key.clone(), h).await,
        "a stolen certificate without its private key must not log in"
    );
}
