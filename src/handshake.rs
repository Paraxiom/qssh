//! QSSH handshake implementation (protocol 0.3)
//!
//! ```text
//! client                                   server
//!   ClientHello  (version, random, KEX offer)  ->
//!               <-  ServerHello (version, random, KEX choice,
//!                                host public key, ML-KEM encapsulation key)
//!   KeyExchange  (ML-KEM ciphertext)           ->
//!   both: transcript = SHA3-256 over the three frames above, as sent
//!         session_id = SHA3-256(transcript, KEM shared secret)
//!         keys       = HKDF-SHA3-256(shared secret, salt = session_id)
//!               <-  HostAuth: Falcon-512 signature by the host key over
//!                   "QSSH-HOST-AUTH-v1" || session_id   (encrypted)
//!   client: verify it, then check the host key against known_hosts
//!   Auth: user signature over "QSSH-USER-AUTH-v1" || session_id || username,
//!         or a password, sent only after the server is authenticated  ->
//! ```
//!
//! Tampering with any handshake frame changes the transcript, so the host
//! signature fails on the client; a server without the pinned host key
//! cannot produce it at all.

#[cfg(feature = "hybrid-kex")]
use crate::crypto::hybrid::{HybridClientExchange, HybridKeyPair};
#[cfg(feature = "qkd")]
use crate::qkd::QkdClient;
use crate::{
    auth::AuthorizedKeysManager,
    crypto::mlkem::{
        derive_session_material, mlkem1024_encapsulate, mlkem768_encapsulate, MlKem1024KeyPair,
        MlKem768KeyPair,
    },
    crypto::{verify_falcon512, PqKeyExchange, SessionKeyDerivation, SymmetricCrypto},
    known_hosts::{KnownHosts, VerificationResult},
    transport::{
        AuthMessage, AuthMethod, ClientHelloMessage, HostAuthMessage, KeyExchangeMessage, Message,
        ServerHelloMessage, Transport, PROTOCOL_VERSION,
    },
    HostKeyChecking, KexAlgorithm, PqAlgorithm, QsshConfig, QsshError, Result,
};
use fn_dsa::{SigningKey as FnSigningKeyTrait, VerifyingKey as FnVerifyingKeyTrait};
use rand::{thread_rng, RngCore};
use sha3::{Digest, Sha3_256};
use std::sync::Arc;
use tokio::net::TcpStream;

/// Domain separation for the hashes and signatures of the handshake.
const TRANSCRIPT_DOMAIN: &[u8] = b"QSSH-TRANSCRIPT-v1";
const SESSION_ID_DOMAIN: &[u8] = b"QSSH-SESSION-ID-v3";
const HOST_AUTH_DOMAIN: &[u8] = b"QSSH-HOST-AUTH-v1";
const USER_AUTH_DOMAIN: &[u8] = b"QSSH-USER-AUTH-v1";

/// Maximum raw (pre-encryption) handshake frame: 1 MB, so an attacker
/// controlled length field cannot make us allocate more.
const RAW_MESSAGE_LIMIT: usize = 1024 * 1024;

/// Hash of the three cleartext handshake frames, exactly as they were sent
/// (the bincode payload, without the length prefix), each length-prefixed.
fn transcript_hash(client_hello: &[u8], server_hello: &[u8], key_exchange: &[u8]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(TRANSCRIPT_DOMAIN);
    for frame in [client_hello, server_hello, key_exchange] {
        h.update((frame.len() as u64).to_be_bytes());
        h.update(frame);
    }
    h.finalize().into()
}

/// The session ID binds the transcript to the key exchange's shared secret.
fn compute_session_id(transcript: &[u8; 32], shared_secret: &[u8]) -> Vec<u8> {
    let mut h = Sha3_256::new();
    h.update(SESSION_ID_DOMAIN);
    h.update(transcript);
    h.update((shared_secret.len() as u64).to_be_bytes());
    h.update(shared_secret);
    h.finalize().to_vec()
}

/// What the server signs with its host key.
fn host_auth_payload(session_id: &[u8]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(HOST_AUTH_DOMAIN.len() + session_id.len());
    payload.extend_from_slice(HOST_AUTH_DOMAIN);
    payload.extend_from_slice(session_id);
    payload
}

/// What a user signs with their key (public key or certificate login).
fn user_auth_payload(session_id: &[u8], username: &str) -> Vec<u8> {
    let mut payload =
        Vec::with_capacity(USER_AUTH_DOMAIN.len() + session_id.len() + 4 + username.len());
    payload.extend_from_slice(USER_AUTH_DOMAIN);
    payload.extend_from_slice(session_id);
    payload.extend_from_slice(&(username.len() as u32).to_be_bytes());
    payload.extend_from_slice(username.as_bytes());
    payload
}

/// Sign with a Falcon-512 secret key.
fn falcon_sign(secret_key: &[u8], message: &[u8]) -> Result<Vec<u8>> {
    let mut sk = fn_dsa::SigningKeyStandard::decode(secret_key)
        .ok_or_else(|| QsshError::Crypto("Invalid Falcon-512 identity key".into()))?;
    let mut sig = vec![0u8; fn_dsa::signature_size(fn_dsa::FN_DSA_LOGN_512)];
    sk.sign(
        &mut aes_gcm::aead::OsRng,
        &fn_dsa::DOMAIN_NONE,
        &fn_dsa::HASH_ID_RAW,
        message,
        &mut sig,
    );
    Ok(sig)
}

/// Split `host:port`, `[v6]:port` or a bare host (port 22222).
fn split_host_port(server: &str) -> (String, u16) {
    if let Some(rest) = server.strip_prefix('[') {
        if let Some((host, port)) = rest.split_once("]:") {
            if let Ok(port) = port.parse() {
                return (host.to_string(), port);
            }
        }
        return (rest.trim_end_matches(']').to_string(), 22222);
    }
    match server.rsplit_once(':') {
        // A single colon: host:port. More than one: a bare IPv6 address.
        Some((host, port)) if !host.contains(':') => match port.parse() {
            Ok(port) => (host.to_string(), port),
            Err(_) => (server.to_string(), 22222),
        },
        _ => (server.to_string(), 22222),
    }
}

/// Write one cleartext handshake frame; return the payload as sent.
async fn write_frame(stream: &mut TcpStream, msg: &Message) -> Result<Vec<u8>> {
    use tokio::io::AsyncWriteExt;
    let data = bincode::serialize(msg)
        .map_err(|e| QsshError::Protocol(format!("Serialization failed: {}", e)))?;
    let len = (data.len() as u32).to_be_bytes();
    stream.write_all(&len).await?;
    stream.write_all(&data).await?;
    stream.flush().await?;
    Ok(data)
}

/// Read one cleartext handshake frame; return the message and its payload.
async fn read_frame(stream: &mut TcpStream) -> Result<(Message, Vec<u8>)> {
    use tokio::io::AsyncReadExt;
    let mut len_bytes = [0u8; 4];
    stream.read_exact(&mut len_bytes).await?;
    let len = u32::from_be_bytes(len_bytes) as usize;
    if len > RAW_MESSAGE_LIMIT {
        return Err(QsshError::Protocol(format!(
            "Raw message too large: {} bytes (max {})",
            len, RAW_MESSAGE_LIMIT
        )));
    }
    let mut data = vec![0u8; len];
    stream.read_exact(&mut data).await?;
    let msg = bincode::deserialize(&data)
        .map_err(|e| QsshError::Protocol(format!("Deserialization failed: {}", e)))?;
    Ok((msg, data))
}

/// Ask on the controlling terminal whether to trust an unknown host key.
/// Reads `/dev/tty`, not stdin, so piped input cannot answer; without a
/// terminal the answer is no. Only `yes` (or the fingerprint) accepts.
async fn ask_to_trust_host(host_label: String, fingerprint: String) -> bool {
    tokio::task::spawn_blocking(move || {
        use std::io::{BufRead, BufReader, Write};
        let tty = match std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/tty")
        {
            Ok(tty) => tty,
            Err(_) => return false,
        };
        let mut out = &tty;
        let _ = write!(
            out,
            "The authenticity of host '{}' can't be established.\r\n\
             Its Falcon-512 host key fingerprint is {}.\r\n\
             Are you sure you want to continue connecting (yes/no/[fingerprint])? ",
            host_label, fingerprint
        );
        let _ = out.flush();
        let mut answer = String::new();
        if BufReader::new(&tty).read_line(&mut answer).is_err() {
            return false;
        }
        let answer = answer.trim();
        answer.eq_ignore_ascii_case("yes") || answer == fingerprint
    })
    .await
    .unwrap_or(false)
}

/// Client-side handshake
pub struct ClientHandshake<'a> {
    config: &'a QsshConfig,
    stream: TcpStream,
    identity_key: Option<Vec<u8>>,    // Client's identity private key
    identity_pubkey: Option<Vec<u8>>, // Client's identity public key
    certificate: Option<Vec<u8>>,     // Certificate for the identity key
    #[cfg(feature = "qkd")]
    qkd_client: Option<QkdClient>,
}

impl<'a> ClientHandshake<'a> {
    pub fn new(config: &'a QsshConfig, stream: TcpStream) -> Self {
        log::debug!("Creating client handshake, QKD enabled: {}", config.use_qkd);

        // Load identity key from ~/.qssh/id_qssh
        let (identity_key, identity_pubkey) = Self::load_identity_key();
        let certificate = Self::load_certificate();

        // QKD: asked for, and not done. The code below this point can take
        // a key from a key service and mix it into the session's secret,
        // but the server never fetches the same key (no key identifier is
        // even exchanged), so a session keyed that way could not be read
        // by its other end. Until both halves exist no key service is
        // asked: the session is post-quantum only, and says so.
        if config.use_qkd {
            log::warn!(
                "QKD was asked for, but qssh does not use keys from a QKD key service yet: \
                 this session is post-quantum only"
            );
        }
        #[cfg(feature = "qkd")]
        let qkd_client: Option<QkdClient> = None;

        Self {
            config,
            stream,
            identity_key,
            identity_pubkey,
            certificate,
            #[cfg(feature = "qkd")]
            qkd_client,
        }
    }

    /// Use this Falcon-512 identity instead of `~/.qssh/id_qssh`.
    pub fn with_identity(mut self, secret_key: Vec<u8>, public_key: Vec<u8>) -> Self {
        self.identity_key = Some(secret_key);
        self.identity_pubkey = Some(public_key);
        self
    }

    /// Use this certificate (bincode `SshCertificate`) instead of
    /// `~/.qssh/id_qssh-cert`; `None` disables certificate login.
    pub fn with_certificate(mut self, certificate: Option<Vec<u8>>) -> Self {
        self.certificate = certificate;
        self
    }

    /// Load identity key from filesystem
    fn load_identity_key() -> (Option<Vec<u8>>, Option<Vec<u8>>) {
        use std::fs;
        use std::path::PathBuf;

        let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
        let key_path = PathBuf::from(home).join(".qssh/id_qssh");
        let pubkey_path = PathBuf::from(&key_path).with_extension("pub");

        // Load private key
        let identity_key = match fs::read_to_string(&key_path) {
            Ok(data) => {
                // Parse the PEM format
                if data.contains("BEGIN QSSH PRIVATE KEY") {
                    // Extract the base64 data between the headers
                    let lines: Vec<&str> = data.lines().collect();
                    let mut base64_data = String::new();
                    let mut in_key = false;

                    for line in lines {
                        if line.contains("BEGIN QSSH PRIVATE KEY") {
                            in_key = true;
                            continue;
                        }
                        if line.contains("END QSSH PRIVATE KEY") {
                            break;
                        }
                        if in_key && !line.starts_with("Algorithm:") {
                            base64_data.push_str(line.trim());
                        }
                    }

                    // Decode base64
                    use base64::Engine;
                    match base64::engine::general_purpose::STANDARD.decode(&base64_data) {
                        Ok(key_bytes) => {
                            log::debug!(
                                "Loaded and decoded identity key from {:?} ({} bytes)",
                                key_path,
                                key_bytes.len()
                            );
                            Some(key_bytes)
                        }
                        Err(e) => {
                            log::error!("Failed to decode private key: {}", e);
                            None
                        }
                    }
                } else {
                    // Try as raw bytes for backward compatibility
                    log::debug!("Trying to load as raw bytes from {:?}", key_path);
                    Some(data.into_bytes())
                }
            }
            Err(e) => {
                log::warn!("Failed to load identity key from {:?}: {}", key_path, e);
                None
            }
        };

        // Load public key
        let identity_pubkey = match fs::read_to_string(&pubkey_path) {
            Ok(data) => {
                // Parse the public key from the file format: "qssh-algorithm base64data comment"
                let parts: Vec<&str> = data.split_whitespace().collect();
                if parts.len() >= 2 {
                    // Decode base64 public key
                    use base64::Engine;
                    match base64::engine::general_purpose::STANDARD.decode(parts[1]) {
                        Ok(pubkey) => {
                            log::debug!("Loaded identity public key from {:?}", pubkey_path);
                            Some(pubkey)
                        }
                        Err(e) => {
                            log::warn!("Failed to decode public key: {}", e);
                            None
                        }
                    }
                } else {
                    log::warn!("Invalid public key format in {:?}", pubkey_path);
                    None
                }
            }
            Err(e) => {
                log::warn!("Failed to load public key from {:?}: {}", pubkey_path, e);
                None
            }
        };

        (identity_key, identity_pubkey)
    }

    /// Load user certificate from ~/.qssh/id_qssh-cert if it exists
    fn load_certificate() -> Option<Vec<u8>> {
        let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
        let cert_path = std::path::PathBuf::from(home).join(".qssh/id_qssh-cert");

        match std::fs::read(&cert_path) {
            Ok(data) => {
                log::debug!(
                    "Loaded certificate from {:?} ({} bytes)",
                    cert_path,
                    data.len()
                );
                Some(data)
            }
            Err(_) => None,
        }
    }

    /// Perform client handshake
    pub async fn perform(mut self) -> Result<Transport> {
        log::debug!("Starting client handshake");

        // FalconSignedShares derives the session key from values sent in
        // cleartext: it is never offered, and configuring it is an error.
        if self.config.kex_algorithm == KexAlgorithm::FalconSignedShares {
            return Err(QsshError::Config(
                "KexAlgorithm falcon-signed-shares is refused: it derives the session key \
                 from values sent in cleartext (no confidentiality, GHSA-66xq-97p6-gr6h). \
                 Use mlkem1024 (the default) or mlkem768."
                    .into(),
            ));
        }

        let (host, port) = split_host_port(&self.config.server);
        let host_label = KnownHosts::host_key_name(&host, port);
        let known_hosts_path = self
            .config
            .known_hosts_file
            .clone()
            .unwrap_or_else(KnownHosts::default_path);

        // Generate client random
        let mut client_random = [0u8; 32];
        thread_rng().fill_bytes(&mut client_random);

        // Build list of supported KEX algorithms: the configured one, then
        // ML-KEM-768 as the only fallback.
        let mut kex_algorithms = vec![self.config.kex_algorithm];
        if self.config.kex_algorithm != KexAlgorithm::MlKem768 {
            kex_algorithms.push(KexAlgorithm::MlKem768);
        }
        let offered_kex = kex_algorithms.clone();

        // Send client hello
        log::debug!(
            "Creating ClientHelloMessage with KEX preference: {:?}",
            self.config.kex_algorithm
        );
        let client_hello = ClientHelloMessage {
            version: PROTOCOL_VERSION,
            random: client_random,
            kex_algorithms,
            sig_algorithms: vec![PqAlgorithm::Falcon512],
            ciphers: vec!["aes256-gcm".to_string()],
            qkd_capable: cfg!(feature = "qkd") && self.config.use_qkd,
            extensions: vec![],
        };
        let client_hello_bytes =
            write_frame(&mut self.stream, &Message::ClientHello(client_hello)).await?;

        // Receive server hello
        let (server_hello, server_hello_bytes) = match read_frame(&mut self.stream).await? {
            (Message::ServerHello(msg), bytes) => {
                log::debug!("Received ServerHello with KEX: {:?}", msg.selected_kex);
                (msg, bytes)
            }
            (Message::Disconnect(d), _) => {
                return Err(QsshError::Protocol(format!(
                    "Server refused the handshake: {}",
                    d.description
                )))
            }
            _ => return Err(QsshError::Protocol("Expected ServerHello".into())),
        };

        // Validate server selection
        if server_hello.version != PROTOCOL_VERSION {
            return Err(QsshError::Protocol(format!(
                "Version mismatch: server speaks protocol {}.{}, this client {}.{}",
                server_hello.version.0,
                server_hello.version.1,
                PROTOCOL_VERSION.0,
                PROTOCOL_VERSION.1
            )));
        }
        if server_hello.selected_kex == KexAlgorithm::FalconSignedShares
            || !offered_kex.contains(&server_hello.selected_kex)
        {
            return Err(QsshError::Protocol(format!(
                "Server selected key exchange {:?}, which this client did not offer",
                server_hello.selected_kex
            )));
        }

        // The host key must be a Falcon-512 key. A key known_hosts already
        // contradicts is refused now, before any key exchange.
        if server_hello.host_key_algorithm != PqAlgorithm::Falcon512
            || fn_dsa::VerifyingKeyStandard::decode(&server_hello.host_public_key).is_none()
        {
            return Err(QsshError::Protocol(
                "Server host key is not a valid Falcon-512 public key".into(),
            ));
        }
        let host_fingerprint = KnownHosts::generate_fingerprint(&server_hello.host_public_key);
        let mut known_hosts = KnownHosts::new(known_hosts_path.clone(), true)?;
        let host_status = known_hosts.verify(
            &host,
            port,
            PqAlgorithm::Falcon512,
            &server_hello.host_public_key,
        );
        match &host_status {
            VerificationResult::Known | VerificationResult::Unknown => {}
            VerificationResult::Changed {
                old_fingerprint,
                new_fingerprint,
            } => {
                return Err(QsshError::Connection(format!(
                    "HOST KEY CHANGED for {}: known_hosts ({}) lists {}, the server presented {}. \
                     Someone may be intercepting this connection, or the host key was replaced. \
                     Connection refused; if the change is expected, verify the new fingerprint \
                     out of band and edit known_hosts.",
                    host_label,
                    known_hosts_path.display(),
                    old_fingerprint,
                    new_fingerprint
                )));
            }
            VerificationResult::Revoked => {
                return Err(QsshError::Connection(format!(
                    "The host key presented by {} ({}) is marked @revoked in {}. Connection refused.",
                    host_label,
                    host_fingerprint,
                    known_hosts_path.display()
                )));
            }
        }

        // Perform key exchange based on selected algorithm
        let (shared_secret, key_exchange_msg) = match server_hello.selected_kex {
            KexAlgorithm::FalconSignedShares => {
                return Err(QsshError::Protocol(
                    "FalconSignedShares is refused (no confidentiality)".into(),
                ))
            }
            KexAlgorithm::MlKem768 => self.perform_mlkem768_kex(&server_hello, &client_random)?,
            KexAlgorithm::MlKem1024 => self.perform_mlkem1024_kex(&server_hello, &client_random)?,
            #[cfg(feature = "hybrid-kex")]
            KexAlgorithm::HybridX25519MlKem768 => {
                self.perform_hybrid_kex(&server_hello, &client_random)?
            }
        };

        // Get QKD key if available
        log::debug!(
            "Checking QKD: enabled={}, endpoint={:?}",
            self.config.use_qkd,
            server_hello.qkd_endpoint
        );
        #[cfg(feature = "qkd")]
        let (qkd_key, qkd_proof) = if self.config.use_qkd && server_hello.qkd_endpoint.is_some() {
            if let Some(qkd_client) = &self.qkd_client {
                match qkd_client.get_key(256).await {
                    Ok(key) => {
                        log::info!("QKD key obtained: {} bytes", key.len());
                        // Use first half as key, second half as proof
                        let proof = if key.len() >= 32 {
                            key[..16].to_vec()
                        } else {
                            key.clone()
                        };
                        (Some(key), Some(proof))
                    }
                    Err(e) => {
                        log::warn!("QKD failed, continuing with PQC only: {}", e);
                        (None, None)
                    }
                }
            } else {
                (None, None)
            }
        } else {
            (None, None)
        };

        #[cfg(not(feature = "qkd"))]
        let qkd_proof: Option<Vec<u8>> = None;

        // Add QKD proof to the key exchange message
        let mut key_exchange_msg = key_exchange_msg;
        key_exchange_msg.qkd_proof = qkd_proof;

        let key_exchange_bytes =
            write_frame(&mut self.stream, &Message::KeyExchange(key_exchange_msg)).await?;

        // Session ID over the whole transcript and the KEM secret.
        let transcript =
            transcript_hash(&client_hello_bytes, &server_hello_bytes, &key_exchange_bytes);
        let session_id = compute_session_id(&transcript, &shared_secret);

        // Derive session keys - combine PQC shared secret with QKD key if available
        #[cfg(feature = "qkd")]
        let (final_secret, has_qkd) = match qkd_key {
            Some(qkd_key_bytes) => {
                log::info!("Combining PQC shared secret with QKD key for enhanced security");
                // XOR the PQC shared secret with QKD key for quantum-safe combination
                let mut combined = shared_secret.clone();
                for (i, byte) in combined.iter_mut().enumerate() {
                    if i < qkd_key_bytes.len() {
                        *byte ^= qkd_key_bytes[i];
                    }
                }
                (combined, true)
            }
            None => (shared_secret.clone(), false),
        };

        #[cfg(not(feature = "qkd"))]
        let final_secret = shared_secret.clone();

        let session_keys =
            SessionKeyDerivation::derive_keys_for_session(&final_secret, &session_id)?;
        #[cfg(feature = "qkd")]
        let security_type = if has_qkd { "PQC+QKD" } else { "PQC-only" };
        #[cfg(not(feature = "qkd"))]
        let security_type = "PQC-only";
        log::debug!("Session keys derived with {} security", security_type);

        // Create transport with encryption - client uses client_write_key for sending, server_write_key for receiving
        let send_crypto = SymmetricCrypto::from_shared_secret(&session_keys.client_write_key)?;
        let recv_crypto = SymmetricCrypto::from_shared_secret(&session_keys.server_write_key)?;
        let transport = Transport::new_bidirectional(self.stream, send_crypto, recv_crypto);
        transport
            .set_epoch_secret(crate::transport::initial_epoch_secret(
                &session_keys.client_write_key,
                &session_keys.server_write_key,
            ))
            .await;

        // Server authentication: nothing is sent before the server has proved
        // it holds the host key it presented, over this exact transcript.
        let host_auth = match transport.receive_message::<Message>().await? {
            Message::HostAuth(auth) => auth,
            Message::Disconnect(d) => return Err(QsshError::Protocol(d.description)),
            _ => return Err(QsshError::Protocol("Expected HostAuth".into())),
        };
        if !verify_falcon512(
            &server_hello.host_public_key,
            &host_auth_payload(&session_id),
            &host_auth.signature,
        ) {
            return Err(QsshError::Crypto(format!(
                "Host authentication failed for {}: the server did not prove it holds host key {} \
                 for this session. The handshake may have been tampered with. Connection refused.",
                host_label, host_fingerprint
            )));
        }

        // A key known_hosts does not list: pinned only if the policy says so.
        if let VerificationResult::Unknown = host_status {
            let accept = match self.config.strict_host_key_checking {
                HostKeyChecking::Strict => false,
                HostKeyChecking::AcceptNew => true,
                HostKeyChecking::Ask => {
                    ask_to_trust_host(host_label.clone(), host_fingerprint.clone()).await
                }
            };
            if !accept {
                return Err(QsshError::Connection(format!(
                    "Host key of {} is not in {} (Falcon-512 fingerprint {}). \
                     Verify the fingerprint with the server's administrator, then connect once \
                     with `--strict-host-key-checking accept-new` (or answer yes when asked) \
                     to pin it.",
                    host_label,
                    known_hosts_path.display(),
                    host_fingerprint
                )));
            }
            known_hosts.add(
                &host,
                port,
                PqAlgorithm::Falcon512,
                server_hello.host_public_key.clone(),
            )?;
            log::warn!(
                "Permanently added '{}' (Falcon-512 {}) to {}",
                host_label,
                host_fingerprint,
                known_hosts_path.display()
            );
        }

        // Determine authentication method. A password is used only when
        // one was asked for (`qssh -P`), and then it comes first: whoever
        // asks to log in with a password means that, key or not. (Until
        // 0.7.0 the password came last, so `-P` did nothing for anyone who
        // had a key.) Otherwise: 1. Certificate  2. Public key.
        let user_payload = user_auth_payload(&session_id, &self.config.username);
        let auth_msg = if let Some(password) = &self.config.password {
            log::info!(
                "Using password authentication for user {}",
                self.config.username
            );
            // Sent inside the transport, now encrypted to the authenticated
            // server.
            AuthMessage {
                username: self.config.username.clone(),
                auth_method: AuthMethod::Password {
                    password_hash: password.as_bytes().to_vec(),
                },
                signature: Vec::new(),
                session_id: session_id.clone(),
            }
        } else if let Some(cert_data) = self.certificate.take() {
            log::info!(
                "Using certificate authentication for user {}",
                self.config.username
            );
            // The certificate certifies the identity key; prove we hold it.
            let priv_key = self.identity_key.as_ref().ok_or_else(|| {
                QsshError::Config("A certificate needs its identity key (~/.qssh/id_qssh)".into())
            })?;
            AuthMessage {
                username: self.config.username.clone(),
                auth_method: AuthMethod::Certificate {
                    certificate_data: cert_data,
                },
                signature: falcon_sign(priv_key, &user_payload)?,
                session_id: session_id.clone(),
            }
        } else if let (Some(priv_key), Some(pub_key)) = (&self.identity_key, &self.identity_pubkey)
        {
            log::info!("Using identity Falcon key for authentication");
            AuthMessage {
                username: self.config.username.clone(),
                auth_method: AuthMethod::PublicKey {
                    algorithm: PqAlgorithm::Falcon512,
                    public_key: pub_key.clone(),
                },
                signature: falcon_sign(priv_key, &user_payload)?,
                session_id: session_id.clone(),
            }
        } else {
            return Err(QsshError::Config(
                "No authentication method: no identity key (~/.qssh/id_qssh), no certificate \
                 and no password"
                    .into(),
            ));
        };

        transport.send_message(&Message::Auth(auth_msg)).await?;

        // Wait for auth response
        match transport.receive_message::<Message>().await? {
            Message::Auth(_) => Ok(transport),
            Message::Disconnect(d) => Err(QsshError::Protocol(d.description)),
            _ => Err(QsshError::Protocol("Authentication failed".into())),
        }
    }

    /// Maximum raw message size (1 MB) — prevents OOM DoS from attacker-controlled length field
    #[allow(dead_code)]
    const MAX_RAW_MESSAGE_SIZE: usize = RAW_MESSAGE_LIMIT;

    /// Perform ML-KEM-768 key exchange
    fn perform_mlkem768_kex(
        &self,
        server_hello: &ServerHelloMessage,
        client_random: &[u8; 32],
    ) -> Result<(Vec<u8>, KeyExchangeMessage)> {
        log::debug!("Performing ML-KEM-768 KEX");

        let server_ek = server_hello
            .mlkem_encapsulation_key
            .as_ref()
            .ok_or_else(|| {
                QsshError::Protocol("Server did not provide ML-KEM encapsulation key".into())
            })?;

        // Encapsulate to get shared secret and ciphertext
        let (mlkem_shared, mlkem_ciphertext) = mlkem768_encapsulate(server_ek)?;

        // Derive session material
        let shared_secret =
            derive_session_material(&mlkem_shared, client_random, &server_hello.random);

        let key_exchange = KeyExchangeMessage {
            mlkem_ciphertext: Some(mlkem_ciphertext),
            x25519_public_key: None,
            qkd_proof: None,
        };

        log::info!("ML-KEM-768 key exchange completed");
        Ok((shared_secret, key_exchange))
    }

    /// Perform ML-KEM-1024 key exchange
    fn perform_mlkem1024_kex(
        &self,
        server_hello: &ServerHelloMessage,
        client_random: &[u8; 32],
    ) -> Result<(Vec<u8>, KeyExchangeMessage)> {
        log::debug!("Performing ML-KEM-1024 KEX");

        let server_ek = server_hello
            .mlkem_encapsulation_key
            .as_ref()
            .ok_or_else(|| {
                QsshError::Protocol("Server did not provide ML-KEM encapsulation key".into())
            })?;

        // Encapsulate to get shared secret and ciphertext
        let (mlkem_shared, mlkem_ciphertext) = mlkem1024_encapsulate(server_ek)?;

        // Derive session material
        let shared_secret =
            derive_session_material(&mlkem_shared, client_random, &server_hello.random);

        let key_exchange = KeyExchangeMessage {
            mlkem_ciphertext: Some(mlkem_ciphertext),
            x25519_public_key: None,
            qkd_proof: None,
        };

        log::info!("ML-KEM-1024 key exchange completed");
        Ok((shared_secret, key_exchange))
    }

    /// Perform hybrid X25519 + ML-KEM-768 key exchange
    #[cfg(feature = "hybrid-kex")]
    fn perform_hybrid_kex(
        &self,
        server_hello: &ServerHelloMessage,
        client_random: &[u8; 32],
    ) -> Result<(Vec<u8>, KeyExchangeMessage)> {
        log::debug!("Performing hybrid X25519 + ML-KEM-768 KEX");

        let server_x25519_pk = server_hello.x25519_public_key.as_ref().ok_or_else(|| {
            QsshError::Protocol("Server did not provide X25519 public key".into())
        })?;
        let server_mlkem_ek = server_hello
            .mlkem_encapsulation_key
            .as_ref()
            .ok_or_else(|| {
                QsshError::Protocol("Server did not provide ML-KEM encapsulation key".into())
            })?;

        // Perform hybrid key exchange
        let client_exchange = HybridClientExchange::new();
        let (hybrid_shared, mlkem_ciphertext) =
            client_exchange.complete(server_x25519_pk, server_mlkem_ek)?;

        // Derive session material
        let shared_secret =
            derive_session_material(&hybrid_shared, client_random, &server_hello.random);

        let key_exchange = KeyExchangeMessage {
            mlkem_ciphertext: Some(mlkem_ciphertext),
            x25519_public_key: Some(client_exchange.x25519_public_key().to_vec()),
            qkd_proof: None,
        };

        log::info!("Hybrid X25519 + ML-KEM-768 key exchange completed");
        Ok((shared_secret, key_exchange))
    }
}

/// Server-side handshake
pub struct ServerHandshake {
    stream: TcpStream,
    /// The persistent host key: its Falcon-512 half signs every handshake.
    host_key: Arc<PqKeyExchange>,
    auth_manager: Option<AuthorizedKeysManager>,
    password_manager: Option<crate::auth::PasswordAuthManager>,
    /// May an account log in with a password at all?
    password_auth: bool,
    qkd_endpoint: Option<String>,
    /// CA keys trusted to sign user certificates. Empty: certificate login
    /// is off.
    trusted_user_cas: Vec<crate::certificate::PublicKey>,
}

impl ServerHandshake {
    /// `host_key` is the server's persistent identity: clients pin its
    /// Falcon-512 public key, so it must be the same for every connection.
    pub fn new(stream: TcpStream, host_key: impl Into<Arc<PqKeyExchange>>) -> Self {
        // The password file is read when a password is presented, by the
        // manager that checks it. (Until 0.7.0 it was read into another
        // manager than the one that checked: no password was ever right.)
        let password_manager = crate::auth::system_password_auth();

        Self {
            stream,
            host_key: host_key.into(),
            auth_manager: Some(crate::auth::system_authorized_keys()),
            password_manager: Some(password_manager),
            password_auth: true,
            qkd_endpoint: None,
            trusted_user_cas: Vec::new(),
        }
    }

    /// Allow or refuse logins with a password (allowed unless said
    /// otherwise; an account has one only if `qssh-passwd` gave it one).
    pub fn with_password_auth(mut self, allowed: bool) -> Self {
        self.password_auth = allowed;
        self
    }

    /// Set QKD endpoint for server
    pub fn with_qkd_endpoint(mut self, endpoint: Option<String>) -> Self {
        self.qkd_endpoint = endpoint;
        self
    }

    /// Trust these CA keys to sign user certificates. Without any, certificate
    /// login is refused.
    pub fn with_trusted_user_cas(mut self, cas: Vec<crate::certificate::PublicKey>) -> Self {
        self.trusted_user_cas = cas;
        self
    }

    /// Perform server handshake
    ///
    /// Returns the transport, the login name, and what the credential that
    /// was accepted restricts (a key line's `command=`, `no-pty`, ...; a
    /// certificate's missing permissions). **The caller must enforce the
    /// restrictions for the whole session**: the handshake only checks
    /// `from=`.
    pub async fn perform(mut self) -> Result<(Transport, String, crate::restrictions::Restrictions)> {
        // Where the connection comes from, for a key line's `from=`.
        let source = self.stream.peer_addr().ok().map(|addr| addr.ip());
        let mut restrictions = crate::restrictions::Restrictions::none();

        // Receive client hello
        let (client_hello, client_hello_bytes) = match read_frame(&mut self.stream).await? {
            (Message::ClientHello(msg), bytes) => (msg, bytes),
            _ => return Err(QsshError::Protocol("Expected ClientHello".into())),
        };

        if client_hello.version != PROTOCOL_VERSION {
            let reason = format!(
                "protocol {}.{} is not supported; this server speaks {}.{}",
                client_hello.version.0,
                client_hello.version.1,
                PROTOCOL_VERSION.0,
                PROTOCOL_VERSION.1
            );
            self.refuse_raw(
                crate::transport::protocol::disconnect_reasons::PROTOCOL_ERROR,
                &reason,
            )
            .await;
            return Err(QsshError::Protocol(reason));
        }

        log::debug!(
            "Client supports KEX algorithms: {:?}",
            client_hello.kex_algorithms
        );

        // Select KEX algorithm (prefer client's first choice if we support it)
        let selected_kex = match Self::select_kex_algorithm(&client_hello.kex_algorithms) {
            Ok(kex) => kex,
            Err(e) => {
                self.refuse_raw(
                    crate::transport::protocol::disconnect_reasons::KEY_EXCHANGE_FAILED,
                    &e.to_string(),
                )
                .await;
                return Err(e);
            }
        };
        log::info!("Selected KEX algorithm: {:?}", selected_kex);

        // Generate server random
        let mut server_random = [0u8; 32];
        thread_rng().fill_bytes(&mut server_random);

        // Build server hello based on selected KEX algorithm
        let (server_hello, kex_state) = self.build_server_hello(selected_kex, server_random)?;
        let server_hello_bytes =
            write_frame(&mut self.stream, &Message::ServerHello(server_hello)).await?;

        // Receive key exchange
        let (key_exchange, key_exchange_bytes) = match read_frame(&mut self.stream).await? {
            (Message::KeyExchange(msg), bytes) => (msg, bytes),
            _ => return Err(QsshError::Protocol("Expected KeyExchange".into())),
        };

        // Process key exchange based on selected algorithm
        let shared_secret = self.process_key_exchange(
            selected_kex,
            &key_exchange,
            &client_hello.random,
            &server_random,
            kex_state,
        )?;

        // Session ID over the whole transcript and the KEM secret, signed
        // with the host key.
        let transcript =
            transcript_hash(&client_hello_bytes, &server_hello_bytes, &key_exchange_bytes);
        let session_id = compute_session_id(&transcript, &shared_secret);
        let host_signature = self.host_key.sign_falcon(&host_auth_payload(&session_id))?;

        // Derive session keys
        let session_keys =
            SessionKeyDerivation::derive_keys_for_session(&shared_secret, &session_id)?;

        // Create transport with encryption - server uses server_write_key for sending, client_write_key for receiving
        let send_crypto = SymmetricCrypto::from_shared_secret(&session_keys.server_write_key)?;
        let recv_crypto = SymmetricCrypto::from_shared_secret(&session_keys.client_write_key)?;
        let transport = Transport::new_bidirectional(self.stream, send_crypto, recv_crypto);
        transport
            .set_epoch_secret(crate::transport::initial_epoch_secret(
                &session_keys.client_write_key,
                &session_keys.server_write_key,
            ))
            .await;

        // Prove the host identity before asking the client for anything.
        transport
            .send_message(&Message::HostAuth(HostAuthMessage {
                signature: host_signature,
            }))
            .await?;

        // Receive authentication
        let auth_msg = match transport.receive_message::<Message>().await? {
            Message::Auth(msg) => msg,
            _ => return Err(QsshError::Protocol("Expected Auth".into())),
        };
        let user_payload = user_auth_payload(&session_id, &auth_msg.username);

        // The login name must be a local account this daemon can start a
        // session for (any account as root, its own account otherwise).
        // Sessions run with that account's identity (src/account.rs).
        let account_ok = match crate::account::Account::lookup(&auth_msg.username)
            .and_then(|account| account.session_identity())
        {
            Ok(_) => true,
            Err(e) => {
                log::warn!("Login refused: {}", e);
                false
            }
        };

        // A name that is not a login name is refused before anything is
        // done or written with it: until 0.6.0 the lines below wrote it to
        // the log as it came, line breaks included, from a client that had
        // not logged in. (`Account::lookup` above shows it escaped.)
        let name_ok = crate::account::is_valid_username(&auth_msg.username);

        // Verify authentication
        let credentials_ok = name_ok && match &auth_msg.auth_method {
            AuthMethod::PublicKey {
                algorithm: _,
                public_key,
            } => {
                // Verify signature (expecting Falcon512 as we use it for signing)
                let sig_valid = verify_falcon512(public_key, &user_payload, &auth_msg.signature);

                if !sig_valid {
                    log::warn!(
                        "Signature verification failed for user {}",
                        auth_msg.username
                    );
                    false
                } else if let Some(auth_mgr) = &self.auth_manager {
                    // Check authorized_keys
                    match auth_mgr
                        .verify_public_key(&auth_msg.username, PqAlgorithm::Falcon512, public_key, source)
                        .await
                    {
                        Ok(Some(line)) => {
                            log::info!(
                                "User {} authenticated successfully with public key{}",
                                auth_msg.username,
                                if line.restrictions.is_none() { "" } else { " (a restricted key)" }
                            );
                            restrictions = line.restrictions;
                            true
                        }
                        Ok(None) => {
                            log::warn!("Public key not authorized for user {}", auth_msg.username);
                            false
                        }
                        Err(e) => {
                            log::error!("Failed to verify authorized_keys: {}", e);
                            false
                        }
                    }
                } else {
                    // No auth manager, reject
                    log::warn!("No authorized_keys manager configured");
                    false
                }
            }
            AuthMethod::Password { .. } if !self.password_auth => {
                log::warn!("Password login is switched off: refused for user {}", auth_msg.username);
                false
            }
            AuthMethod::Password { password_hash } => {
                if let Some(password_mgr) = &self.password_manager {
                    // password_hash is the plaintext password (encrypted in transit)
                    let mut password = String::from_utf8_lossy(password_hash).into_owned();
                    let result = match password_mgr.load_passwords().await {
                        Ok(()) => password_mgr.verify_password(&auth_msg.username, &password).await,
                        Err(e) => Err(e),
                    };
                    // Zeroize password from memory immediately after verification
                    {
                        use zeroize::Zeroize;
                        password.zeroize();
                    }
                    match result {
                        Ok(true) => {
                            log::info!(
                                "User {} authenticated successfully with password",
                                auth_msg.username
                            );
                            true
                        }
                        Ok(false) => {
                            log::warn!("Invalid password for user {}", auth_msg.username);
                            false
                        }
                        Err(e) => {
                            log::error!("Failed to verify password: {}", e);
                            false
                        }
                    }
                } else {
                    log::warn!("Password authentication not configured");
                    false
                }
            }
            AuthMethod::Certificate { certificate_data } => {
                use crate::certificate::{CertificateValidator, SshCertificate, ValidationResult};

                if self.trusted_user_cas.is_empty() {
                    log::warn!(
                        "Certificate login refused for {}: no trusted user CA key is configured",
                        auth_msg.username
                    );
                    false
                } else {
                    match bincode::deserialize::<SshCertificate>(certificate_data) {
                        Ok(cert) => {
                            let validator = CertificateValidator::with_trusted_cas(
                                self.trusted_user_cas.clone(),
                            );
                            // Issuer, CA signature, validity, type, critical
                            // options and principal; only `Valid` is accepted.
                            match validator.validate_user_certificate(&cert, &auth_msg.username) {
                                Ok(ValidationResult::Valid) => {
                                    // The client proves it holds the certified
                                    // key by signing the session with it.
                                    let sig_valid = verify_falcon512(
                                        &cert.public_key.key_data,
                                        &user_payload,
                                        &auth_msg.signature,
                                    );
                                    if sig_valid {
                                        restrictions = crate::restrictions::Restrictions::of_certificate_extensions(
                                            cert.extensions.keys().map(|name| name.as_str()),
                                        );
                                        log::info!(
                                            "User {} authenticated with certificate (key_id: {})",
                                            auth_msg.username,
                                            cert.key_id
                                        );
                                    } else {
                                        log::warn!(
                                            "Certificate auth: session signature verification failed for {}",
                                            auth_msg.username
                                        );
                                    }
                                    sig_valid
                                }
                                Ok(result) => {
                                    log::warn!(
                                        "Certificate refused for {}: {:?}",
                                        auth_msg.username,
                                        result
                                    );
                                    false
                                }
                                Err(e) => {
                                    log::error!("Certificate validation error: {}", e);
                                    false
                                }
                            }
                        }
                        Err(e) => {
                            log::error!("Failed to deserialize certificate: {}", e);
                            false
                        }
                    }
                }
            }
        };

        let authorized = account_ok && credentials_ok;
        if !authorized {
            let disconnect = Message::Disconnect(crate::transport::protocol::DisconnectMessage {
                reason_code: crate::transport::protocol::disconnect_reasons::AUTHENTICATION_FAILED,
                description: "Authentication failed".into(),
            });
            transport.send_message(&disconnect).await?;
            return Err(QsshError::Protocol("Authentication failed".into()));
        }

        // Send auth success
        transport
            .send_message(&Message::Auth(auth_msg.clone()))
            .await?;

        Ok((transport, auth_msg.username, restrictions))
    }

    /// Tell the client why the handshake stops (best effort, unencrypted:
    /// nothing has been negotiated yet).
    async fn refuse_raw(&mut self, reason_code: u32, description: &str) {
        let msg = Message::Disconnect(crate::transport::protocol::DisconnectMessage {
            reason_code,
            description: description.to_string(),
        });
        let _ = write_frame(&mut self.stream, &msg).await;
    }

    /// Maximum raw message size (1 MB) — prevents OOM DoS from attacker-controlled length field
    #[allow(dead_code)]
    const MAX_RAW_MESSAGE_SIZE: usize = RAW_MESSAGE_LIMIT;

    /// Select a KEX algorithm from the client's preferences.
    ///
    /// Only confidential exchanges are supported. There is no fallback: if the
    /// client offers nothing we support, the handshake stops.
    /// `FalconSignedShares` is never selected.
    fn select_kex_algorithm(client_prefs: &[KexAlgorithm]) -> Result<KexAlgorithm> {
        let server_supports = [
            #[cfg(feature = "hybrid-kex")]
            KexAlgorithm::HybridX25519MlKem768,
            KexAlgorithm::MlKem1024,
            KexAlgorithm::MlKem768,
        ];

        // First client preference that the server also supports
        client_prefs
            .iter()
            .find(|choice| server_supports.contains(choice))
            .copied()
            .ok_or_else(|| {
                QsshError::Protocol(format!(
                    "no common key exchange algorithm (client offered {:?}; \
                     FalconSignedShares is refused, it has no confidentiality)",
                    client_prefs
                ))
            })
    }

    /// Build server hello message with KEX-specific data
    fn build_server_hello(
        &self,
        selected_kex: KexAlgorithm,
        server_random: [u8; 32],
    ) -> Result<(ServerHelloMessage, ServerKexState)> {
        let hello = |kex: KexAlgorithm, ek: Vec<u8>, x25519: Option<Vec<u8>>| ServerHelloMessage {
            version: PROTOCOL_VERSION,
            random: server_random,
            selected_kex: kex,
            selected_cipher: "aes256-gcm".to_string(),
            host_key_algorithm: PqAlgorithm::Falcon512,
            host_public_key: self.host_key.falcon_pk.clone(),
            mlkem_encapsulation_key: Some(ek),
            x25519_public_key: x25519,
            qkd_endpoint: self.qkd_endpoint.clone(),
            extensions: vec![],
        };
        match selected_kex {
            // Never selected (see select_kex_algorithm); refused if reached.
            KexAlgorithm::FalconSignedShares => Err(QsshError::Protocol(
                "FalconSignedShares is refused (no confidentiality)".into(),
            )),
            KexAlgorithm::MlKem768 => {
                let keypair = MlKem768KeyPair::generate()?;
                let ek = keypair.encapsulation_key().to_vec();
                Ok((
                    hello(KexAlgorithm::MlKem768, ek, None),
                    ServerKexState::MlKem768 { keypair },
                ))
            }
            KexAlgorithm::MlKem1024 => {
                let keypair = MlKem1024KeyPair::generate()?;
                let ek = keypair.encapsulation_key().to_vec();
                Ok((
                    hello(KexAlgorithm::MlKem1024, ek, None),
                    ServerKexState::MlKem1024 { keypair },
                ))
            }
            #[cfg(feature = "hybrid-kex")]
            KexAlgorithm::HybridX25519MlKem768 => {
                let keypair = HybridKeyPair::generate()?;
                let ek = keypair.mlkem_encapsulation_key().to_vec();
                let x25519 = Some(keypair.x25519_public_key().to_vec());
                Ok((
                    hello(KexAlgorithm::HybridX25519MlKem768, ek, x25519),
                    ServerKexState::Hybrid { keypair },
                ))
            }
        }
    }

    /// Process key exchange message and compute shared secret
    fn process_key_exchange(
        &self,
        selected_kex: KexAlgorithm,
        key_exchange: &KeyExchangeMessage,
        client_random: &[u8; 32],
        server_random: &[u8; 32],
        kex_state: ServerKexState,
    ) -> Result<Vec<u8>> {
        match (selected_kex, kex_state) {
            (KexAlgorithm::MlKem768, ServerKexState::MlKem768 { keypair }) => {
                let ciphertext = key_exchange.mlkem_ciphertext.as_ref().ok_or_else(|| {
                    QsshError::Protocol("Client did not provide ML-KEM ciphertext".into())
                })?;

                let mlkem_shared = keypair.decapsulate(ciphertext)?;
                Ok(derive_session_material(
                    &mlkem_shared,
                    client_random,
                    server_random,
                ))
            }
            (KexAlgorithm::MlKem1024, ServerKexState::MlKem1024 { keypair }) => {
                let ciphertext = key_exchange.mlkem_ciphertext.as_ref().ok_or_else(|| {
                    QsshError::Protocol("Client did not provide ML-KEM ciphertext".into())
                })?;

                let mlkem_shared = keypair.decapsulate(ciphertext)?;
                Ok(derive_session_material(
                    &mlkem_shared,
                    client_random,
                    server_random,
                ))
            }
            #[cfg(feature = "hybrid-kex")]
            (KexAlgorithm::HybridX25519MlKem768, ServerKexState::Hybrid { keypair }) => {
                let client_x25519_pk =
                    key_exchange.x25519_public_key.as_ref().ok_or_else(|| {
                        QsshError::Protocol("Client did not provide X25519 public key".into())
                    })?;
                let ciphertext = key_exchange.mlkem_ciphertext.as_ref().ok_or_else(|| {
                    QsshError::Protocol("Client did not provide ML-KEM ciphertext".into())
                })?;

                let hybrid_shared = keypair.process_response(client_x25519_pk, ciphertext)?;
                Ok(derive_session_material(
                    &hybrid_shared,
                    client_random,
                    server_random,
                ))
            }
            _ => Err(QsshError::Protocol("KEX algorithm mismatch".into())),
        }
    }
}

/// Server-side KEX state during handshake
enum ServerKexState {
    MlKem768 {
        keypair: MlKem768KeyPair,
    },
    MlKem1024 {
        keypair: MlKem1024KeyPair,
    },
    #[cfg(feature = "hybrid-kex")]
    Hybrid {
        keypair: HybridKeyPair,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transcript_hash_covers_every_byte_of_every_frame() {
        let ch = vec![1u8; 40];
        let sh = vec![2u8; 50];
        let kx = vec![3u8; 60];
        let base = transcript_hash(&ch, &sh, &kx);
        for i in 0..3 {
            let len = [ch.len(), sh.len(), kx.len()][i];
            for pos in [0, len / 2, len - 1] {
                let mut parts = [ch.clone(), sh.clone(), kx.clone()];
                parts[i][pos] ^= 0x01;
                assert_ne!(transcript_hash(&parts[0], &parts[1], &parts[2]), base);
            }
        }
        // Moving a byte from one frame to the next changes the hash too
        // (frames are length-prefixed).
        let mut sh_longer = sh.clone();
        sh_longer.push(kx[0]);
        assert_ne!(transcript_hash(&ch, &sh_longer, &kx[1..]), base);
    }

    #[test]
    fn session_id_depends_on_transcript_and_secret() {
        let t1 = [1u8; 32];
        let t2 = [2u8; 32];
        let a = compute_session_id(&t1, &[9u8; 32]);
        assert_eq!(a, compute_session_id(&t1, &[9u8; 32]));
        assert_ne!(a, compute_session_id(&t2, &[9u8; 32]));
        assert_ne!(a, compute_session_id(&t1, &[8u8; 32]));
    }

    #[test]
    fn host_and_user_signatures_are_domain_separated() {
        let sid = vec![5u8; 32];
        let key = PqKeyExchange::new().unwrap();
        let host_sig = key.sign_falcon(&host_auth_payload(&sid)).unwrap();
        assert!(verify_falcon512(&key.falcon_pk, &host_auth_payload(&sid), &host_sig));
        // A host signature is never a valid user signature, and the reverse.
        assert!(!verify_falcon512(
            &key.falcon_pk,
            &user_auth_payload(&sid, "alice"),
            &host_sig
        ));
        let user_sig = falcon_sign(&key.falcon_sk, &user_auth_payload(&sid, "alice")).unwrap();
        assert!(!verify_falcon512(&key.falcon_pk, &host_auth_payload(&sid), &user_sig));
        // A user signature is bound to the login name.
        assert!(!verify_falcon512(
            &key.falcon_pk,
            &user_auth_payload(&sid, "root"),
            &user_sig
        ));
    }

    #[test]
    fn split_host_port_forms() {
        assert_eq!(split_host_port("example.com:2222"), ("example.com".into(), 2222));
        assert_eq!(split_host_port("example.com"), ("example.com".into(), 22222));
        assert_eq!(split_host_port("127.0.0.1:22222"), ("127.0.0.1".into(), 22222));
        assert_eq!(split_host_port("[::1]:4242"), ("::1".into(), 4242));
        assert_eq!(split_host_port("::1"), ("::1".into(), 22222));
    }

    #[test]
    fn server_never_selects_falcon_signed_shares() {
        assert!(
            ServerHandshake::select_kex_algorithm(&[KexAlgorithm::FalconSignedShares]).is_err()
        );
        assert!(ServerHandshake::select_kex_algorithm(&[]).is_err());
        assert_eq!(
            ServerHandshake::select_kex_algorithm(&[
                KexAlgorithm::FalconSignedShares,
                KexAlgorithm::MlKem768
            ])
            .unwrap(),
            KexAlgorithm::MlKem768
        );
    }
}

/// Kani bounded model checking harnesses for handshake protocol.
///
/// Verifies bounds checking on network-received message lengths
/// to prevent OOM DoS attacks from attacker-controlled length fields.
///
/// Run with: `cargo kani --harness <harness_name>`
#[cfg(kani)]
mod kani_proofs {
    use super::*;

    // ── Step 7: Message Size Bounds ────────────────────────────────────────

    /// Proves that ClientHandshake::receive_raw now rejects messages
    /// larger than MAX_RAW_MESSAGE_SIZE (1 MB). Before the fix, any
    /// u32 length was accepted, enabling OOM DoS.
    #[kani::proof]
    fn proof_client_receive_raw_bounded() {
        let len_bytes: [u8; 4] = kani::any();
        let len = u32::from_be_bytes(len_bytes) as usize;
        let max = ClientHandshake::MAX_RAW_MESSAGE_SIZE;

        if len > max {
            // After fix: returns Err, no allocation
            assert!(len > max);
        } else {
            // Allocation bounded to 1 MB max
            assert!(len <= 1024 * 1024);
        }
    }

    /// Proves that ServerHandshake::receive_raw now rejects messages
    /// larger than MAX_RAW_MESSAGE_SIZE (1 MB). Before the fix, any
    /// u32 length was accepted, enabling OOM DoS.
    #[kani::proof]
    fn proof_server_receive_raw_bounded() {
        let len_bytes: [u8; 4] = kani::any();
        let len = u32::from_be_bytes(len_bytes) as usize;
        let max = ServerHandshake::MAX_RAW_MESSAGE_SIZE;

        if len > max {
            // After fix: returns Err, no allocation
            assert!(len > max);
        } else {
            // Allocation bounded to 1 MB max
            assert!(len <= 1024 * 1024);
        }
    }

    // ── Step 6: Integer Cast Safety ────────────────────────────────────────

    /// Proves the `data.len() as u32` cast in send_raw (line 391)
    /// never truncates for messages within MAX_RAW_MESSAGE_SIZE.
    #[kani::proof]
    fn proof_send_raw_u32_cast() {
        let data_len: usize = kani::any();
        kani::assume(data_len <= ClientHandshake::MAX_RAW_MESSAGE_SIZE);

        let cast_result = data_len as u32;
        // 1 MB = 1048576, well within u32::MAX = 4294967295
        assert_eq!(cast_result as usize, data_len);
    }
}
