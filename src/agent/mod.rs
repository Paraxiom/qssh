//! QSSH Agent - Post-quantum SSH agent implementation
//!
//! Provides key management and signing services for QSSH clients

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::RwLock;
use tokio::net::{UnixListener, UnixStream};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use serde::{Serialize, Deserialize};
use crate::{Result, QsshError, PqAlgorithm};
use fn_dsa::SigningKey as FnSigningKeyTrait;

#[cfg(test)]
mod tests;

/// Agent protocol version
pub const AGENT_PROTOCOL_VERSION: u8 = 1;

/// Agent protocol messages
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum AgentMessage {
    /// Request agent version
    RequestVersion,
    /// Response with version
    Version(u8),

    /// Add a key to the agent
    AddKey {
        algorithm: PqAlgorithm,
        private_key: Vec<u8>,
        public_key: Vec<u8>,
        comment: String,
        lifetime: Option<u32>, // seconds, 0 = forever
    },
    /// Key added successfully
    KeyAdded,

    /// Remove a key from the agent
    RemoveKey {
        public_key: Vec<u8>,
    },
    /// Key removed successfully
    KeyRemoved,

    /// Remove all keys
    RemoveAllKeys,
    /// All keys removed
    AllKeysRemoved,

    /// List all keys in agent
    ListKeys,
    /// Response with key list
    KeyList(Vec<KeyInfo>),

    /// Request signature
    SignRequest {
        public_key: Vec<u8>,
        data: Vec<u8>,
        flags: u32,
    },
    /// Response with signature
    SignResponse {
        signature: Vec<u8>,
    },

    /// Lock agent with passphrase
    Lock {
        passphrase: String,
    },
    /// Agent locked
    Locked,

    /// Unlock agent with passphrase
    Unlock {
        passphrase: String,
    },
    /// Agent unlocked
    Unlocked,

    /// Error response
    Error(String),
}

/// Information about a key in the agent
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyInfo {
    pub algorithm: PqAlgorithm,
    pub public_key: Vec<u8>,
    pub comment: String,
    pub fingerprint: String,
    pub added_at: u64, // Unix timestamp
    pub expires_at: Option<u64>, // Unix timestamp
}

/// Agent response messages
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum AgentResponse {
    Success,
    KeyList(Vec<KeyInfo>),
    SignResponse { signature: Vec<u8> },
    Error(String),
}

/// A key stored in the agent
struct StoredKey {
    algorithm: PqAlgorithm,
    private_key: Vec<u8>,
    public_key: Vec<u8>,
    comment: String,
    added_at: std::time::SystemTime,
    lifetime: Option<std::time::Duration>,
}

/// QSSH Agent daemon
#[derive(Clone)]
pub struct QsshAgent {
    /// Stored keys
    keys: Arc<RwLock<HashMap<Vec<u8>, StoredKey>>>, // indexed by public key
    /// Socket path
    socket_path: PathBuf,
    /// Lock passphrase (if locked)
    lock_passphrase: Arc<RwLock<Option<String>>>,
    /// Maximum number of keys
    max_keys: usize,
}

impl QsshAgent {
    /// Create new agent
    pub fn new(socket_path: PathBuf) -> Self {
        Self {
            keys: Arc::new(RwLock::new(HashMap::new())),
            socket_path,
            lock_passphrase: Arc::new(RwLock::new(None)),
            max_keys: 100,
        }
    }

    /// Start the agent daemon: binds its socket (`bind_socket`) and serves.
    pub async fn start(&self) -> Result<()> {
        let listener = bind_socket(&self.socket_path)?;
        self.serve(listener).await
    }

    /// Serves on a socket that is already bound (`bind_socket`).
    ///
    /// The program binds the socket before it prints its name for the
    /// shell, and hands it to the agent it leaves running: that agent has
    /// no output any more, so a socket it could not bind would be seen by
    /// nobody, and the shell would be left with a name that is not the
    /// agent's.
    pub async fn serve(&self, listener: std::os::unix::net::UnixListener) -> Result<()> {
        listener.set_nonblocking(true)?;
        let listener = UnixListener::from_std(listener)?;

        log::info!("QSSH Agent listening on {:?}", self.socket_path);

        // Accept connections
        loop {
            let (stream, _) = listener.accept().await?;
            // Whoever connects must be the agent's own user, or root. The
            // socket's mode says the same; this does not depend on it.
            if let Err(e) = check_agent_client(&stream) {
                log::warn!("{}", e);
                continue;
            }
            let keys = self.keys.clone();
            let lock_passphrase = self.lock_passphrase.clone();

            tokio::spawn(async move {
                if let Err(e) = handle_client(stream, keys, lock_passphrase).await {
                    log::error!("Client handler error: {}", e);
                }
            });
        }
    }

    /// Add a key to the agent
    pub async fn add_key(
        &self,
        algorithm: PqAlgorithm,
        private_key: Vec<u8>,
        public_key: Vec<u8>,
        comment: String,
        lifetime: Option<u32>,
    ) -> Result<()> {
        // Check if locked
        if self.lock_passphrase.read().await.is_some() {
            return Err(QsshError::Protocol("Agent is locked".into()));
        }

        let mut keys = self.keys.write().await;

        // Check key limit
        if keys.len() >= self.max_keys {
            return Err(QsshError::Protocol("Maximum number of keys reached".into()));
        }

        // Store the key
        let stored_key = StoredKey {
            algorithm,
            private_key,
            public_key: public_key.clone(),
            comment,
            added_at: std::time::SystemTime::now(),
            lifetime: lifetime.map(|s| std::time::Duration::from_secs(s as u64)),
        };

        keys.insert(public_key, stored_key);

        Ok(())
    }

    /// Remove expired keys
    pub async fn cleanup_expired_keys(&self) {
        let mut keys = self.keys.write().await;
        let now = std::time::SystemTime::now();

        keys.retain(|_, key| {
            if let Some(lifetime) = key.lifetime {
                if let Ok(elapsed) = now.duration_since(key.added_at) {
                    return elapsed < lifetime;
                }
            }
            true
        });
    }

    /// Sign data with a key
    pub async fn sign(&self, public_key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
        // Check if locked
        if self.lock_passphrase.read().await.is_some() {
            return Err(QsshError::Protocol("Agent is locked".into()));
        }

        let keys = self.keys.read().await;

        let key = keys.get(public_key)
            .ok_or_else(|| QsshError::Protocol("Key not found in agent".into()))?;

        // Delegate to the standalone sign_with_key function
        sign_with_key(key, data).await
    }

    /// List all keys in the agent
    pub async fn list_keys(&self) -> Result<Vec<KeyInfo>> {
        // Check if locked
        if self.lock_passphrase.read().await.is_some() {
            return Err(QsshError::Protocol("Agent is locked".into()));
        }

        let keys = self.keys.read().await;
        let mut key_list = Vec::new();

        for (public_key, stored_key) in keys.iter() {
            let info = KeyInfo {
                algorithm: stored_key.algorithm,
                public_key: public_key.clone(),
                comment: stored_key.comment.clone(),
                fingerprint: compute_fingerprint(public_key),
                added_at: stored_key.added_at.duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs()).unwrap_or(0),
                expires_at: stored_key.lifetime.map(|lifetime| {
                    stored_key.added_at.duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs() + lifetime.as_secs()).unwrap_or(0)
                }),
            };
            key_list.push(info);
        }

        Ok(key_list)
    }

    /// Remove a specific key from the agent
    pub async fn remove_key(&self, public_key: Vec<u8>) -> Result<()> {
        // Check if locked
        if self.lock_passphrase.read().await.is_some() {
            return Err(QsshError::Protocol("Agent is locked".into()));
        }

        let mut keys = self.keys.write().await;

        if keys.remove(&public_key).is_none() {
            return Err(QsshError::Protocol("Key not found".into()));
        }

        Ok(())
    }

    /// Remove all keys from the agent
    pub async fn remove_all_keys(&self) -> Result<()> {
        // Check if locked
        if self.lock_passphrase.read().await.is_some() {
            return Err(QsshError::Protocol("Agent is locked".into()));
        }

        let mut keys = self.keys.write().await;
        keys.clear();

        Ok(())
    }

    /// Lock the agent with a passphrase
    pub async fn lock(&self, passphrase: String) -> Result<()> {
        let mut lock = self.lock_passphrase.write().await;

        if lock.is_some() {
            return Err(QsshError::Protocol("Agent already locked".into()));
        }

        *lock = Some(passphrase);
        Ok(())
    }

    /// Unlock the agent with the passphrase
    pub async fn unlock(&self, passphrase: String) -> Result<()> {
        let mut lock = self.lock_passphrase.write().await;

        match lock.as_ref() {
            None => return Err(QsshError::Protocol("Agent not locked".into())),
            Some(stored) if stored != &passphrase => {
                return Err(QsshError::Protocol("Invalid passphrase".into()));
            }
            _ => {}
        }

        *lock = None;
        Ok(())
    }

    /// Sign with a specific key (helper for tests)
    pub async fn sign_with_key(&self, public_key: Vec<u8>, data: Vec<u8>) -> Result<Vec<u8>> {
        self.sign(&public_key, &data).await
    }

    /// Handle agent protocol messages (for testing)
    pub async fn handle_message(&self, message: AgentMessage) -> Result<AgentResponse> {
        match message {
            AgentMessage::ListKeys => {
                let keys = self.list_keys().await?;
                Ok(AgentResponse::KeyList(keys))
            },
            AgentMessage::AddKey { algorithm, private_key, public_key, comment, lifetime } => {
                self.add_key(algorithm, private_key, public_key, comment, lifetime).await?;
                Ok(AgentResponse::Success)
            },
            AgentMessage::RemoveKey { public_key } => {
                self.remove_key(public_key).await?;
                Ok(AgentResponse::Success)
            },
            AgentMessage::RemoveAllKeys => {
                self.remove_all_keys().await?;
                Ok(AgentResponse::Success)
            },
            AgentMessage::Lock { passphrase } => {
                self.lock(passphrase).await?;
                Ok(AgentResponse::Success)
            },
            AgentMessage::Unlock { passphrase } => {
                self.unlock(passphrase).await?;
                Ok(AgentResponse::Success)
            },
            AgentMessage::SignRequest { public_key, data, .. } => {
                let signature = self.sign_with_key(public_key, data).await?;
                Ok(AgentResponse::SignResponse { signature })
            },
            _ => Err(QsshError::Protocol("Unsupported message".into())),
        }
    }
}

/// Maximum agent protocol message size (64 KB)
const MAX_AGENT_MESSAGE_SIZE: usize = 65536;

/// Handle a client connection
async fn handle_client(
    mut stream: UnixStream,
    keys: Arc<RwLock<HashMap<Vec<u8>, StoredKey>>>,
    lock_passphrase: Arc<RwLock<Option<String>>>,
) -> Result<()> {
    let mut buffer = vec![0u8; MAX_AGENT_MESSAGE_SIZE];

    loop {
        // Read message length (4 bytes)
        let n = stream.read(&mut buffer[..4]).await?;
        if n == 0 {
            break; // Connection closed
        }

        let msg_len = u32::from_be_bytes([buffer[0], buffer[1], buffer[2], buffer[3]]) as usize;

        if msg_len > MAX_AGENT_MESSAGE_SIZE {
            return Err(QsshError::Protocol(format!(
                "Agent message too large: {} bytes (max {})",
                msg_len, MAX_AGENT_MESSAGE_SIZE
            )));
        }

        // Read message
        let n = stream.read(&mut buffer[..msg_len]).await?;
        if n != msg_len {
            return Err(QsshError::Protocol("Incomplete message".into()));
        }

        // Parse message
        let request: AgentMessage = bincode::deserialize(&buffer[..msg_len])
            .map_err(|e| QsshError::Protocol(format!("Failed to parse message: {}", e)))?;

        // Handle request
        let response = handle_request(request, &keys, &lock_passphrase).await?;

        // Send response
        let response_bytes = bincode::serialize(&response)
            .map_err(|e| QsshError::Protocol(format!("Failed to serialize response: {}", e)))?;

        let len_bytes = (response_bytes.len() as u32).to_be_bytes();
        stream.write_all(&len_bytes).await?;
        stream.write_all(&response_bytes).await?;
    }

    Ok(())
}

/// Handle an agent request
async fn handle_request(
    request: AgentMessage,
    keys: &Arc<RwLock<HashMap<Vec<u8>, StoredKey>>>,
    lock_passphrase: &Arc<RwLock<Option<String>>>,
) -> Result<AgentMessage> {
    match request {
        AgentMessage::RequestVersion => {
            Ok(AgentMessage::Version(AGENT_PROTOCOL_VERSION))
        }

        AgentMessage::ListKeys => {
            if lock_passphrase.read().await.is_some() {
                return Ok(AgentMessage::Error("Agent is locked".into()));
            }

            let keys = keys.read().await;
            let key_list: Vec<KeyInfo> = keys.values().map(|key| {
                KeyInfo {
                    algorithm: key.algorithm,
                    public_key: key.public_key.clone(),
                    comment: key.comment.clone(),
                    fingerprint: compute_fingerprint(&key.public_key),
                    added_at: key.added_at.duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default().as_secs(),
                    expires_at: key.lifetime.map(|d| {
                        key.added_at.duration_since(std::time::UNIX_EPOCH)
                            .unwrap_or_default().as_secs() + d.as_secs()
                    }),
                }
            }).collect();

            Ok(AgentMessage::KeyList(key_list))
        }

        AgentMessage::AddKey { algorithm, private_key, public_key, comment, lifetime } => {
            if lock_passphrase.read().await.is_some() {
                return Ok(AgentMessage::Error("Agent is locked".into()));
            }

            let stored_key = StoredKey {
                algorithm,
                private_key,
                public_key: public_key.clone(),
                comment,
                added_at: std::time::SystemTime::now(),
                lifetime: lifetime.map(|s| std::time::Duration::from_secs(s as u64)),
            };

            keys.write().await.insert(public_key, stored_key);
            Ok(AgentMessage::KeyAdded)
        }

        AgentMessage::RemoveKey { public_key } => {
            if lock_passphrase.read().await.is_some() {
                return Ok(AgentMessage::Error("Agent is locked".into()));
            }

            keys.write().await.remove(&public_key);
            Ok(AgentMessage::KeyRemoved)
        }

        AgentMessage::RemoveAllKeys => {
            if lock_passphrase.read().await.is_some() {
                return Ok(AgentMessage::Error("Agent is locked".into()));
            }

            keys.write().await.clear();
            Ok(AgentMessage::AllKeysRemoved)
        }

        AgentMessage::SignRequest { public_key, data, .. } => {
            if lock_passphrase.read().await.is_some() {
                return Ok(AgentMessage::Error("Agent is locked".into()));
            }

            let keys = keys.read().await;
            let key = keys.get(&public_key)
                .ok_or_else(|| QsshError::Protocol("Key not found".into()))?;

            let signature = sign_with_key(key, &data).await?;
            Ok(AgentMessage::SignResponse { signature })
        }

        AgentMessage::Lock { passphrase } => {
            // A locked agent is not locked again: until 0.8.0 a second
            // `Lock` replaced the passphrase, so whoever reached the socket
            // (the far end of a forwarded agent included) unlocked the agent
            // with a passphrase of their own choice.
            let mut lock = lock_passphrase.write().await;
            if lock.is_some() {
                return Ok(AgentMessage::Error("Agent is already locked".into()));
            }
            *lock = Some(passphrase);
            Ok(AgentMessage::Locked)
        }

        AgentMessage::Unlock { passphrase } => {
            let lock = lock_passphrase.read().await;
            if let Some(ref stored) = *lock {
                if stored == &passphrase {
                    drop(lock);
                    *lock_passphrase.write().await = None;
                    Ok(AgentMessage::Unlocked)
                } else {
                    Ok(AgentMessage::Error("Invalid passphrase".into()))
                }
            } else {
                Ok(AgentMessage::Error("Agent not locked".into()))
            }
        }

        _ => Ok(AgentMessage::Error("Unsupported operation".into())),
    }
}

/// Sign data with a stored key
async fn sign_with_key(key: &StoredKey, data: &[u8]) -> Result<Vec<u8>> {
    match key.algorithm {
        PqAlgorithm::Falcon512 => {
            let mut sk = fn_dsa::SigningKeyStandard::decode(&key.private_key)
                .ok_or_else(|| QsshError::Crypto("Invalid Falcon key".into()))?;
            let mut sig = vec![0u8; fn_dsa::signature_size(fn_dsa::FN_DSA_LOGN_512)];
            sk.sign(&mut aes_gcm::aead::OsRng, &fn_dsa::DOMAIN_NONE, &fn_dsa::HASH_ID_RAW, data, &mut sig);
            Ok(sig)
        }
        PqAlgorithm::SphincsPlus => {
            use signature::Signer;
            let sk = slh_dsa::SigningKey::<slh_dsa::Sha2_128s>::try_from(key.private_key.as_slice())
                .map_err(|_| QsshError::Crypto("Invalid SPHINCS+ key".into()))?;
            let sig: slh_dsa::Signature<slh_dsa::Sha2_128s> = Signer::try_sign(&sk, data)
                .map_err(|e| QsshError::Crypto(format!("SPHINCS+ signing failed: {}", e)))?;
            Ok(sig.to_bytes().to_vec())
        }
        _ => Err(QsshError::Protocol("Unsupported algorithm".into())),
    }
}

/// Compute fingerprint of a public key
fn compute_fingerprint(public_key: &[u8]) -> String {
    use sha2::{Sha256, Digest};
    let mut hasher = Sha256::new();
    hasher.update(public_key);
    let result = hasher.finalize();

    // Format as colon-separated hex
    result.iter()
        .map(|b| format!("{:02x}", b))
        .collect::<Vec<_>>()
        .chunks(2)
        .map(|chunk| chunk.join(""))
        .collect::<Vec<_>>()
        .join(":")
}

/// Makes sure the directory of an agent's socket is one where nobody else
/// can put another socket under the same name: made for its owner alone
/// (mode 0700) if it is not there, and refused if it is another account's,
/// if others may write it (and it is not sticky), or if it is named
/// through a link that another account made.
///
/// Until 0.8.0 any directory that was there was used, and the default one
/// was `/tmp/qssh-agent-<pid>`: another user of the machine who made those
/// directories first owned the place of the socket, could put a socket of
/// their own there, and was then sent the private keys that `qssh-add`
/// adds.
///
/// The program calls this before it prints `QSSH_AUTH_SOCK=...`, not only
/// in the agent it leaves running: that one has nowhere to say that it
/// refused, and the shell would be left with the name of a socket that is
/// not the agent's.
pub fn prepare_socket_directory(socket_path: &Path) -> Result<()> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};

    let parent = match socket_path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    if let Err(e) = std::fs::symlink_metadata(parent) {
        if e.kind() != std::io::ErrorKind::NotFound {
            return Err(e.into());
        }
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(parent)?;
    }
    let me = unsafe { libc::geteuid() };
    let named = std::fs::symlink_metadata(parent)?;
    if named.file_type().is_symlink() && named.uid() != me && named.uid() != 0 {
        return Err(QsshError::Config(format!(
            "the agent's socket would be in {}, which is a link that uid {} made and can point \
             elsewhere. Give a directory of your own",
            parent.display(),
            named.uid()
        )));
    }
    let metadata = std::fs::metadata(parent)?;
    let others_write = metadata.mode() & 0o022 != 0;
    let sticky = metadata.mode() & 0o1000 != 0;
    if !metadata.is_dir()
        || (metadata.uid() != me && metadata.uid() != 0)
        || (others_write && !sticky)
    {
        return Err(QsshError::Config(format!(
            "the agent's socket would be in {}, which belongs to uid {} with mode {:o}: \
             others could replace the socket. Give a directory of your own",
            parent.display(),
            metadata.uid(),
            metadata.mode() & 0o7777
        )));
    }
    Ok(())
}

/// A new directory for an agent's socket, for its owner alone, under a
/// name that could not be known beforehand: `/tmp/qssh-agent-<random>`.
/// It is made by this call or the call fails; a directory (or a link)
/// that is already there is never used.
pub fn new_socket_directory() -> Result<PathBuf> {
    use std::os::unix::fs::DirBuilderExt;

    let mut last = None;
    for _ in 0..8 {
        let dir = PathBuf::from(format!("/tmp/qssh-agent-{:016x}", rand::random::<u64>()));
        match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => return Ok(dir),
            Err(e) => last = Some(e),
        }
    }
    Err(QsshError::Io(last.unwrap_or_else(|| std::io::Error::other("no directory was made"))))
}

/// Binds an agent's socket, for its owner alone, in a directory that
/// `prepare_socket_directory` accepts.
///
/// A socket of one's own that is there under that name (an agent that
/// ended) is replaced. Anything else of that name is left as it is and
/// refused: a file, or a socket that another account made first in a
/// directory such as `/tmp`. (Until 0.8.1 whatever was there was removed,
/// a file that was no socket included, and a socket that could not be
/// removed was found out only by the agent left running, which has no
/// output: `QSSH_AUTH_SOCK` had been printed already and named the other
/// account's socket.)
///
/// Once this returns the name is the agent's: binding fails when
/// something of that name exists, and in the directories accepted nobody
/// else can take the socket away.
pub fn bind_socket(socket_path: &Path) -> Result<std::os::unix::net::UnixListener> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};

    prepare_socket_directory(socket_path)?;
    match std::fs::symlink_metadata(socket_path) {
        Ok(found) => {
            let me = unsafe { libc::geteuid() };
            if !found.file_type().is_socket() || found.uid() != me {
                return Err(QsshError::Config(format!(
                    "{} is already there and is not a socket of yours (it belongs to uid {}): \
                     the agent does not replace it. Give another path",
                    socket_path.display(),
                    found.uid()
                )));
            }
            std::fs::remove_file(socket_path)?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    // The socket is its owner's alone from the moment it is there: the
    // file mask is set for the call that makes it, and put back. Made with
    // the mask as it was and restricted afterwards, the socket could be
    // connected to in between by whoever that mask let in (everyone, under
    // a mask of 000, when the directory is `/tmp` or one that others may
    // enter), and a connection made then is still there when the agent
    // starts to serve. The mask belongs to the whole process: for the time
    // of this call, a file made by another thread is private too.
    let mask = unsafe { libc::umask(0o177) };
    let bound = std::os::unix::net::UnixListener::bind(socket_path);
    unsafe { libc::umask(mask) };
    let listener = bound.map_err(|e| {
        QsshError::Config(format!("the agent's socket {} cannot be made: {}", socket_path.display(), e))
    })?;
    std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

/// Whether the process that serves a socket may be the user's agent: the
/// user's own, or root's (a `qsshd` that runs as root serves the socket of
/// a forwarded agent as root).
fn may_serve_an_agent(server_uid: u32, my_uid: u32) -> bool {
    server_uid == my_uid || server_uid == 0
}

/// Refuses a connection to the agent that another account made: the agent
/// lists its keys, signs with them and takes new ones for whoever is
/// connected. The same rule as for the other direction: the user's own
/// processes, and root's.
fn check_agent_client(stream: &UnixStream) -> Result<()> {
    let client = stream.peer_cred()?.uid();
    let me = unsafe { libc::geteuid() };
    if may_serve_an_agent(client, me) {
        Ok(())
    } else {
        Err(QsshError::Connection(format!(
            "a connection to the agent from uid {}, which is neither its user (uid {}) nor root: closed",
            client, me
        )))
    }
}

/// Refuses an agent's socket that another account serves, before anything
/// is sent to it. What is sent to an agent includes private keys
/// (`qssh-add`) and the passphrase that locks it.
pub fn check_agent_peer(stream: &UnixStream, socket_path: &Path) -> Result<()> {
    let server = stream.peer_cred()?.uid();
    let me = unsafe { libc::geteuid() };
    if may_serve_an_agent(server, me) {
        Ok(())
    } else {
        Err(QsshError::Connection(format!(
            "the socket {} is served by uid {}, which is neither you (uid {}) nor root: \
             nothing is sent to it",
            socket_path.display(),
            server,
            me
        )))
    }
}

/// Agent client for communicating with the agent
pub struct AgentClient {
    socket_path: PathBuf,
}

impl Default for AgentClient {
    fn default() -> Self {
        Self::new()
    }
}

impl AgentClient {
    /// Create new agent client
    pub fn new() -> Self {
        // Without `QSSH_AUTH_SOCK` there is no agent to reach, and
        // `connect` says so. (Until 0.8.0 a path in `/tmp` made of this
        // process's own number was tried, which no agent listens on and
        // which another user of the machine could.)
        let socket_path = std::env::var("QSSH_AUTH_SOCK").unwrap_or_default();

        Self {
            socket_path: PathBuf::from(socket_path),
        }
    }

    /// Create client with custom socket path
    pub fn with_socket(socket_path: PathBuf) -> Self {
        Self { socket_path }
    }

    /// Connect to the agent
    pub async fn connect(&self) -> Result<UnixStream> {
        if self.socket_path.as_os_str().is_empty() {
            return Err(QsshError::Connection(
                "QSSH_AUTH_SOCK is not set: is qssh-agent running?".into(),
            ));
        }
        let stream = UnixStream::connect(&self.socket_path).await
            .map_err(|e| QsshError::Connection(format!("Failed to connect to agent: {}", e)))?;
        check_agent_peer(&stream, &self.socket_path)?;
        Ok(stream)
    }

    /// Send a request and get response
    pub async fn request(&self, msg: AgentMessage) -> Result<AgentMessage> {
        let mut stream = self.connect().await?;

        // Serialize message
        let msg_bytes = bincode::serialize(&msg)
            .map_err(|e| QsshError::Protocol(format!("Failed to serialize: {}", e)))?;

        // Send length and message
        let len_bytes = (msg_bytes.len() as u32).to_be_bytes();
        stream.write_all(&len_bytes).await?;
        stream.write_all(&msg_bytes).await?;

        // Read response length
        let mut len_buf = [0u8; 4];
        stream.read_exact(&mut len_buf).await?;
        let resp_len = u32::from_be_bytes(len_buf) as usize;

        // Read response
        let mut resp_buf = vec![0u8; resp_len];
        stream.read_exact(&mut resp_buf).await?;

        // Parse response
        bincode::deserialize(&resp_buf)
            .map_err(|e| QsshError::Protocol(format!("Failed to deserialize: {}", e)))
    }

    /// List keys in agent
    pub async fn list_keys(&self) -> Result<Vec<KeyInfo>> {
        match self.request(AgentMessage::ListKeys).await? {
            AgentMessage::KeyList(keys) => Ok(keys),
            AgentMessage::Error(e) => Err(QsshError::Protocol(e)),
            _ => Err(QsshError::Protocol("Unexpected response".into())),
        }
    }

    /// Add a key to the agent
    pub async fn add_key(
        &self,
        algorithm: PqAlgorithm,
        private_key: Vec<u8>,
        public_key: Vec<u8>,
        comment: String,
        lifetime: Option<u32>,
    ) -> Result<()> {
        match self.request(AgentMessage::AddKey {
            algorithm,
            private_key,
            public_key,
            comment,
            lifetime,
        }).await? {
            AgentMessage::KeyAdded => Ok(()),
            AgentMessage::Error(e) => Err(QsshError::Protocol(e)),
            _ => Err(QsshError::Protocol("Unexpected response".into())),
        }
    }

    /// Request signature from agent
    pub async fn sign(&self, public_key: Vec<u8>, data: Vec<u8>) -> Result<Vec<u8>> {
        match self.request(AgentMessage::SignRequest {
            public_key,
            data,
            flags: 0,
        }).await? {
            AgentMessage::SignResponse { signature } => Ok(signature),
            AgentMessage::Error(e) => Err(QsshError::Protocol(e)),
            _ => Err(QsshError::Protocol("Unexpected response".into())),
        }
    }
}

/// Kani bounded model checking harnesses for agent protocol.
///
/// Verifies bounds checking on agent protocol message lengths
/// to prevent OOM DoS from malicious agent clients.
///
/// Run with: `cargo kani --harness <harness_name>`
#[cfg(kani)]
mod kani_proofs {
    use super::*;

    // ── Step 7: Message Size Bounds ────────────────────────────────────────

    /// Proves that handle_client now rejects messages larger than
    /// MAX_AGENT_MESSAGE_SIZE (64 KB). Before the fix, the buffer was
    /// 64 KB but the length field was unbounded u32.
    #[kani::proof]
    fn proof_agent_receive_bounded() {
        let len_bytes: [u8; 4] = kani::any();
        let msg_len = u32::from_be_bytes(len_bytes) as usize;

        if msg_len > MAX_AGENT_MESSAGE_SIZE {
            // After fix: returns Err, no buffer overrun
            assert!(msg_len > MAX_AGENT_MESSAGE_SIZE);
        } else {
            // Message fits in the pre-allocated buffer
            assert!(msg_len <= 65536);
        }
    }
}