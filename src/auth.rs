//! Authentication module for QSSH
//!
//! Handles authorized_keys parsing and public key validation

use crate::{Result, QsshError, PqAlgorithm};
use std::path::{Path, PathBuf};
use std::collections::HashMap;
use crate::restrictions::Restrictions;
use tokio::fs;
use tokio::io::{AsyncBufReadExt, BufReader};
use sha3::{Sha3_256, Digest};
use argon2::{Argon2, Algorithm, Version, Params, PasswordHasher, PasswordVerifier};
use argon2::password_hash::{SaltString, rand_core::OsRng};

/// Authorized key entry
#[derive(Debug, Clone)]
pub struct AuthorizedKey {
    /// Key type (e.g., "qssh-falcon", "qssh-sphincs")
    pub key_type: String,
    /// Base64-encoded public key
    pub key_data: String,
    /// Optional comment
    pub comment: Option<String>,
    /// What the line restricts (`command=`, `from=`, `no-pty`, ...). The
    /// server enforces it for the whole session.
    pub restrictions: Restrictions,
}

/// Manages authorized keys for users
pub struct AuthorizedKeysManager {
    /// Base path for authorized_keys files (`<base>/<user>/.qssh/...`);
    /// `None`: the account's home directory from the user database.
    base_path: Option<PathBuf>,
    /// Cache of loaded keys
    cache: tokio::sync::Mutex<HashMap<String, Vec<AuthorizedKey>>>,
}

impl AuthorizedKeysManager {
    /// Create new authorized keys manager
    pub fn new(base_path: PathBuf) -> Self {
        Self {
            base_path: Some(base_path),
            cache: tokio::sync::Mutex::new(HashMap::new()),
        }
    }

    /// Look keys up under each account's home directory, as the system user
    /// database gives it (`~user/.qssh/authorized_keys`, then `.ssh`).
    pub fn from_account_homes() -> Self {
        Self {
            base_path: None,
            cache: tokio::sync::Mutex::new(HashMap::new()),
        }
    }
    
    /// Load authorized keys for a user
    pub async fn load_user_keys(&self, username: &str) -> Result<Vec<AuthorizedKey>> {
        // Check cache first
        {
            let cache = self.cache.lock().await;
            if let Some(keys) = cache.get(username) {
                return Ok(keys.clone());
            }
        }
        
        // The login name comes from the network: it must be a plain login
        // name before it goes anywhere near a path.
        if !crate::account::is_valid_username(username) {
            return Err(QsshError::Connection(format!("Invalid login name {:?}", username)));
        }
        // Whose the file may be: the account's, the administrator's, or
        // (under `QSSH_AUTH_PATH`) the daemon's own account's.
        let (home, owners) = match &self.base_path {
            Some(base) => {
                let mut owners = vec![0, unsafe { libc::geteuid() }];
                if let Ok(account) = crate::account::Account::lookup(username) {
                    owners.push(account.uid);
                }
                (base.join(username), owners)
            }
            None => {
                let account = crate::account::Account::lookup(username)?;
                (account.home, vec![0, account.uid])
            }
        };

        // Try .qssh first, then fall back to .ssh
        let qssh_path = home.join(".qssh").join("authorized_keys");
        let ssh_path = home.join(".ssh").join("authorized_keys");
        
        let keys_path = if qssh_path.exists() {
            qssh_path
        } else {
            ssh_path
        };
        
        log::info!("Looking for authorized_keys at: {:?}", keys_path);
        
        // Load keys from file
        check_keys_directories(&keys_path, &home, &owners)?;
        let keys = self.load_keys_from_file(&keys_path, &owners).await?;
        
        // Update cache
        {
            let mut cache = self.cache.lock().await;
            cache.insert(username.to_string(), keys.clone());
        }
        
        Ok(keys)
    }
    
    /// Load keys from a file.
    ///
    /// The file is the account's to write, and the daemon (root, in the
    /// packaged service) reads it for a client that has not logged in yet.
    /// So it is read only if it is an ordinary file of at most
    /// [`MAX_AUTHORIZED_KEYS_BYTES`], owned by one of `owners`, that nobody
    /// but its owner may write, in directories of which the same is true
    /// (`check_keys_directories`), as OpenSSH's `StrictModes` asks. Until
    /// 0.8.0 none of this was checked: a file that others could write let
    /// them in as the account, and a link to `/dev/zero` was read until
    /// the daemon had no memory left.
    async fn load_keys_from_file(&self, path: &Path, owners: &[u32]) -> Result<Vec<AuthorizedKey>> {
        let text = read_keys_file(path, owners)?;
        let mut keys = Vec::new();

        for line in text.lines() {
            // Skip empty lines and comments
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }

            // Parse the line
            if let Some(key) = self.parse_key_line(line) {
                keys.push(key);
            }
        }

        Ok(keys)
    }

    /// Parse a single authorized_keys line. `None`: the line authorizes
    /// nobody, which is also the answer when its restrictions cannot be
    /// read or name one that qsshd does not enforce (src/restrictions.rs).
    fn parse_key_line(&self, line: &str) -> Option<AuthorizedKey> {
        let (field, rest) = match crate::restrictions::split_line(line) {
            Ok(parts) => parts,
            Err(why) => {
                log::warn!("A key line is refused: {}", why);
                return None;
            }
        };
        let mut parts = rest.split_whitespace();
        let key_type = parts.next()?;
        let key_data = parts.next()?.to_string();
        let remaining: Vec<&str> = parts.collect();
        let comment = (!remaining.is_empty()).then(|| remaining.join(" "));

        // Only accept quantum-safe key types
        if !key_type.starts_with("qssh-") {
            // What the line holds is not written to the log: the file is
            // the account's to choose, and it may be a link to a file that
            // is no list of keys at all.
            log::warn!("Ignoring a key line whose type is not a qssh one");
            return None;
        }

        let restrictions = match field {
            None => Restrictions::none(),
            Some(field) => match Restrictions::parse(field) {
                Ok(restrictions) => restrictions,
                Err(why) => {
                    // Never the key with fewer restrictions than its line
                    // asks for: the key is refused.
                    log::warn!(
                        "The {} key line of {} is refused: {}",
                        key_type,
                        comment.as_deref().unwrap_or("(no comment)"),
                        why
                    );
                    return None;
                }
            },
        };

        Some(AuthorizedKey {
            key_type: key_type.to_string(),
            key_data,
            comment,
            restrictions,
        })
    }

    /// Find the line that authorizes this key for `username`, coming from
    /// `source`. As with OpenSSH, the first line that holds the key and
    /// whose `from=` list (if it has one) holds the source decides; its
    /// restrictions come back with it and bind the session. A line with a
    /// `from=` list never matches an unknown source.
    pub async fn verify_public_key(
        &self,
        username: &str,
        algorithm: PqAlgorithm,
        public_key: &[u8],
        source: Option<std::net::IpAddr>,
    ) -> Result<Option<AuthorizedKey>> {
        let keys = self.load_user_keys(username).await?;

        // Convert algorithm to key type
        let expected_type = match algorithm {
            PqAlgorithm::Falcon512 => "qssh-falcon512",
            PqAlgorithm::SphincsPlus => "qssh-sphincs+",
            _ => return Ok(None),
        };

        // Encode public key to base64 for comparison
        use base64::Engine;
        let key_b64 = base64::engine::general_purpose::STANDARD.encode(public_key);

        let mut refused_by_from = false;
        for key in keys {
            if key.key_type != expected_type || key.key_data != key_b64 {
                continue;
            }
            let from_ok = match source {
                Some(addr) => key.restrictions.allows_source(addr),
                None => key.restrictions.allows_any_source(),
            };
            if from_ok {
                return Ok(Some(key));
            }
            refused_by_from = true;
        }
        if refused_by_from {
            log::warn!(
                "A key of {} is restricted to other addresses than {}: refused",
                username,
                source.map(|a| a.to_string()).unwrap_or_else(|| "an unknown address".into())
            );
        }
        Ok(None)
    }
}

/// The largest authorized_keys file that is read.
pub const MAX_AUTHORIZED_KEYS_BYTES: u64 = 1024 * 1024;

/// The text of an authorized_keys file, if it is one that may be trusted
/// (see `load_keys_from_file`). The checks are made on the file that was
/// opened, not on its name.
fn read_keys_file(path: &Path, owners: &[u32]) -> Result<String> {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let refused = |why: String| QsshError::Config(format!("{} is not used: {}", path.display(), why));
    // Without waiting: opening a pipe that nobody writes to would never return.
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.file_type().is_file() {
        return Err(refused("it is not an ordinary file".into()));
    }
    if !owners.contains(&metadata.uid()) {
        return Err(refused(format!(
            "it belongs to uid {}, neither the account nor the administrator",
            metadata.uid()
        )));
    }
    if metadata.mode() & 0o022 != 0 {
        return Err(refused(format!(
            "others than its owner may write it (mode {:o}); `chmod go-w` it",
            metadata.mode() & 0o777
        )));
    }
    if metadata.len() > MAX_AUTHORIZED_KEYS_BYTES {
        return Err(refused(format!("it is larger than {} bytes", MAX_AUTHORIZED_KEYS_BYTES)));
    }
    let mut text = String::new();
    file.take(MAX_AUTHORIZED_KEYS_BYTES + 1).read_to_string(&mut text)?;
    if text.len() as u64 > MAX_AUTHORIZED_KEYS_BYTES {
        return Err(refused(format!("it is larger than {} bytes", MAX_AUTHORIZED_KEYS_BYTES)));
    }
    Ok(text)
}

/// Whether the directories of an authorized_keys file can be trusted: each
/// one from the file's own up to the account's home (up to `/` when the
/// file is somewhere else, through a link) is owned by one of `owners` and
/// is writable by nobody but its owner. Whoever can write one of them can
/// put another file under the name, for instance a link to any file of the
/// account's that holds a key line, and that file would pass the checks of
/// `read_keys_file`.
///
/// The same is asked of the directories the file is named through, from
/// `path`'s own up to `home`. When the name is a link they are not those
/// the file is in, and they are the ones in which the link can be replaced:
/// judged only by where the file is, a link in a `.qssh` that anyone may
/// write, to a file in directories that are in order, would be followed.
///
/// A file that is not there is not this function's business: opening it
/// says so.
fn check_keys_directories(path: &Path, home: &Path, owners: &[u32]) -> Result<()> {
    use std::os::unix::fs::MetadataExt;

    let Ok(real) = std::fs::canonicalize(path) else { return Ok(()) };
    let real_home = std::fs::canonicalize(home).ok();
    let check = |dir: &Path| -> Result<()> {
        let metadata = std::fs::metadata(dir)?;
        let why = if !owners.contains(&metadata.uid()) {
            format!("belongs to uid {}, neither the account nor the administrator", metadata.uid())
        } else if metadata.mode() & 0o022 != 0 {
            format!(
                "may be written by others than its owner (mode {:o}); `chmod go-w` it",
                metadata.mode() & 0o7777
            )
        } else {
            return Ok(());
        };
        Err(QsshError::Config(format!(
            "{} is not used: the directory {} {}",
            path.display(),
            dir.display(),
            why
        )))
    };

    // Where the file is.
    let mut next = real.parent();
    while let Some(dir) = next {
        check(dir)?;
        if Some(dir) == real_home.as_deref() {
            break;
        }
        next = dir.parent();
    }
    // Where it is named.
    let mut next = path.parent();
    while let Some(dir) = next.filter(|dir| !dir.as_os_str().is_empty()) {
        check(dir)?;
        if dir == home {
            break;
        }
        next = dir.parent();
    }
    Ok(())
}

/// Create default authorized_keys manager for system
/// `QSSH_AUTH_PATH=<dir>` replaces the home directories with `<dir>/<user>`.
pub fn system_authorized_keys() -> AuthorizedKeysManager {
    match std::env::var("QSSH_AUTH_PATH") {
        Ok(base_path) => AuthorizedKeysManager::new(PathBuf::from(base_path)),
        Err(_) => AuthorizedKeysManager::from_account_homes(),
    }
}

/// Password authentication manager
pub struct PasswordAuthManager {
    /// Path to shadow-like password file for QSSH
    password_file: PathBuf,
    /// In-memory password cache (username -> hashed password)
    passwords: tokio::sync::RwLock<HashMap<String, String>>,
}

impl PasswordAuthManager {
    /// Create new password auth manager
    pub fn new(password_file: PathBuf) -> Self {
        Self {
            password_file,
            passwords: tokio::sync::RwLock::new(HashMap::new()),
        }
    }

    /// Load passwords from file. A file that does not exist holds no
    /// password: nobody logs in with one.
    ///
    /// A file that its group or anyone else may write is refused: whoever
    /// can write it can give any account a password of their choice.
    pub async fn load_passwords(&self) -> Result<()> {
        if !self.password_file.exists() {
            log::debug!("Password file does not exist: {:?}", self.password_file);
            *self.passwords.write().await = HashMap::new();
            return Ok(());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&self.password_file).await?.permissions().mode();
            if mode & 0o022 != 0 {
                *self.passwords.write().await = HashMap::new();
                return Err(QsshError::Config(format!(
                    "the password file {} may be written by others than its owner (mode {:o}): not used",
                    self.password_file.display(),
                    mode & 0o777
                )));
            }
        }

        let file = fs::File::open(&self.password_file).await?;
        let reader = BufReader::new(file);
        let mut lines = reader.lines();
        let mut passwords = HashMap::new();

        while let Some(line) = lines.next_line().await? {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }

            // Format: username:hashed_password
            if let Some((username, hash)) = line.split_once(':') {
                passwords.insert(username.to_string(), hash.to_string());
            }
        }

        *self.passwords.write().await = passwords;
        Ok(())
    }

    /// Verify password for user.
    /// Supports both Argon2id (PHC format, starting with `$argon2id$`) and
    /// legacy SHA3-256 hex hashes for backward compatibility.
    ///
    /// An empty password is never right, whatever the file holds. (Until
    /// 0.7.0 `qssh-passwd -d` "deleted" a password by storing the empty
    /// one.)
    pub async fn verify_password(&self, username: &str, password: &str) -> Result<bool> {
        if password.is_empty() {
            let _ = hash_password_argon2id("an empty password takes as long to refuse");
            return Ok(false);
        }
        let passwords = self.passwords.read().await;

        if let Some(stored_hash) = passwords.get(username) {
            if stored_hash.starts_with("$argon2id$") {
                // New Argon2id PHC string format
                Ok(verify_password_argon2id(password, stored_hash))
            } else {
                // Legacy SHA3-256 hex hash — verify then auto-upgrade
                let legacy_hash = hash_password_sha3(password);
                if stored_hash == &legacy_hash {
                    // Upgrade to Argon2id on successful legacy login
                    drop(passwords); // release read lock
                    if let Ok(new_hash) = hash_password_argon2id(password) {
                        let mut passwords = self.passwords.write().await;
                        passwords.insert(username.to_string(), new_hash);
                        // Best-effort save — don't fail login if save fails
                        drop(passwords);
                        let _ = self.save_passwords().await;
                    }
                    Ok(true)
                } else {
                    Ok(false)
                }
            }
        } else {
            // User not found — constant-time-ish: still hash to avoid timing leak
            let _ = hash_password_argon2id(password);
            Ok(false)
        }
    }

    /// Set password for user (admin function). Uses Argon2id with random salt.
    pub async fn set_password(&self, username: &str, password: &str) -> Result<()> {
        let password_hash = hash_password_argon2id(password)
            .map_err(|e| QsshError::Crypto(format!("Failed to hash password: {}", e)))?;

        {
            let mut passwords = self.passwords.write().await;
            passwords.insert(username.to_string(), password_hash);
        }

        // Save to file
        self.save_passwords().await?;
        Ok(())
    }

    /// Take an account's password away: it can no longer log in with one.
    /// `false`: it had none.
    pub async fn remove_password(&self, username: &str) -> Result<bool> {
        let had_one = self.passwords.write().await.remove(username).is_some();
        if had_one {
            self.save_passwords().await?;
        }
        Ok(had_one)
    }

    /// Does this account have a password here?
    pub async fn has_password(&self, username: &str) -> bool {
        self.passwords.read().await.contains_key(username)
    }

    /// Save passwords to file: written beside it, readable and writable by
    /// its owner only, then put in its place in one step.
    async fn save_passwords(&self) -> Result<()> {
        let passwords = self.passwords.read().await;
        let mut content = String::new();

        content.push_str("# QSSH Password File\n");
        content.push_str("# Format: username:argon2id_phc_string (or legacy sha3_256_hex)\n\n");

        for (username, hash) in passwords.iter() {
            content.push_str(&format!("{}:{}\n", username, hash));
        }

        let mut beside = self.password_file.clone().into_os_string();
        beside.push(format!(".new.{}", std::process::id()));
        let beside = PathBuf::from(beside);
        let mut options = fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        options.mode(0o600);
        let written = async {
            use tokio::io::AsyncWriteExt;
            let mut file = options.open(&beside).await?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                // If it was there already, with other rights.
                file.set_permissions(std::fs::Permissions::from_mode(0o600)).await?;
            }
            file.write_all(content.as_bytes()).await?;
            file.sync_all().await?;
            fs::rename(&beside, &self.password_file).await
        }
        .await;
        if written.is_err() {
            let _ = fs::remove_file(&beside).await;
        }
        written?;
        Ok(())
    }
}

/// Hash password using Argon2id with random 16-byte salt.
/// Returns a PHC string: `$argon2id$v=19$m=19456,t=2,p=1$<salt>$<hash>`
///
/// Parameters: m=19 MiB, t=2 iterations, p=1 lane (OWASP minimum recommendation)
pub fn hash_password_argon2id(password: &str) -> std::result::Result<String, String> {
    let salt = SaltString::generate(&mut OsRng);
    let params = Params::new(19 * 1024, 2, 1, Some(32))
        .map_err(|e| format!("Argon2 params error: {}", e))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let hash = argon2.hash_password(password.as_bytes(), &salt)
        .map_err(|e| format!("Argon2 hash error: {}", e))?;
    Ok(hash.to_string())
}

/// Verify a password against an Argon2id PHC string.
pub fn verify_password_argon2id(password: &str, phc_string: &str) -> bool {
    let parsed = match argon2::PasswordHash::new(phc_string) {
        Ok(h) => h,
        Err(_) => return false,
    };
    Argon2::default().verify_password(password.as_bytes(), &parsed).is_ok()
}

/// Legacy SHA3-256 password hash (for backward compatibility with existing password files).
pub fn hash_password_sha3(password: &str) -> String {
    let mut hasher = Sha3_256::new();
    hasher.update(password.as_bytes());
    let result = hasher.finalize();
    hex::encode(result)
}

/// Hash password — public API, now uses Argon2id.
/// Callers that need the legacy SHA3-256 hash should call `hash_password_sha3()`.
pub fn hash_password(password: &str) -> String {
    hash_password_argon2id(password)
        .unwrap_or_else(|_| hash_password_sha3(password))
}

/// Create default password manager
pub fn system_password_auth() -> PasswordAuthManager {
    let password_file = std::env::var("QSSH_PASSWORD_FILE")
        .unwrap_or_else(|_| "/etc/qssh/passwords".to_string());

    PasswordAuthManager::new(PathBuf::from(password_file))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The login name comes from the network. 0.5.0 joined it into the
    /// authorized_keys path as is, so `../victim` read another directory's
    /// keys (CBOM finding 5).
    #[tokio::test]
    async fn a_login_name_cannot_leave_the_base_directory() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("home");
        let victim = dir.path().join("victim").join(".qssh");
        std::fs::create_dir_all(&base).unwrap();
        std::fs::create_dir_all(&victim).unwrap();
        std::fs::write(victim.join("authorized_keys"), "qssh-falcon512 AAAA victim@host\n").unwrap();
        let mgr = AuthorizedKeysManager::new(base);
        assert!(mgr.load_user_keys("../victim").await.is_err());
        assert!(mgr.load_user_keys("..").await.is_err());
        assert!(mgr.load_user_keys("a/b").await.is_err());
    }

    /// The daemon reads this file, as root in the packaged service, for a
    /// client that has not logged in. Until 0.8.0 it read whatever was
    /// there.
    #[tokio::test]
    async fn a_key_file_that_cannot_be_trusted_is_not_read() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let mgr = AuthorizedKeysManager::new(dir.path().to_path_buf());
        let file_of = |user: &str| {
            let qssh_dir = dir.path().join(user).join(".qssh");
            std::fs::create_dir_all(&qssh_dir).unwrap();
            qssh_dir.join("authorized_keys")
        };
        let line = "qssh-falcon512 AAAA user@host\n";
        let mode = |path: &Path, mode: u32| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap()
        };

        // The ordinary case is read.
        let good = file_of("good");
        std::fs::write(&good, line).unwrap();
        mode(&good, 0o644);
        assert_eq!(mgr.load_user_keys("good").await.unwrap().len(), 1);

        // A file anyone, or its group, may write: whoever can write it logs in.
        for (user, bits) in [("anyone", 0o666), ("group", 0o664)] {
            let path = file_of(user);
            std::fs::write(&path, line).unwrap();
            mode(&path, bits);
            let refusal = mgr.load_user_keys(user).await.err().map(|e| e.to_string());
            assert!(refusal.is_some_and(|e| e.contains("may write")), "mode {bits:o} was read");
        }

        // Not an ordinary file. (A link to /dev/zero was read without end;
        // /dev/null stands for it here.)
        std::os::unix::fs::symlink("/dev/null", file_of("device")).unwrap();
        let refusal = mgr.load_user_keys("device").await.err().map(|e| e.to_string());
        assert!(refusal.is_some_and(|e| e.contains("ordinary file")), "a device was read");

        // Far larger than any list of keys.
        let huge = file_of("huge");
        std::fs::write(&huge, vec![b'#'; MAX_AUTHORIZED_KEYS_BYTES as usize + 1]).unwrap();
        mode(&huge, 0o644);
        let refusal = mgr.load_user_keys("huge").await.err().map(|e| e.to_string());
        assert!(refusal.is_some_and(|e| e.contains("larger")), "a file over the limit was read");
    }

    #[tokio::test]
    async fn a_key_file_in_a_directory_others_may_write_is_not_read() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let mgr = AuthorizedKeysManager::new(dir.path().to_path_buf());
        let mode = |path: &Path, mode: u32| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap()
        };
        // An account whose home, key directory and key file are in order.
        let account = |user: &str| {
            let home = dir.path().join(user);
            let qssh_dir = home.join(".qssh");
            std::fs::create_dir_all(&qssh_dir).unwrap();
            mode(&home, 0o755);
            mode(&qssh_dir, 0o700);
            let file = qssh_dir.join("authorized_keys");
            std::fs::write(&file, "qssh-falcon512 AAAA user@host\n").unwrap();
            mode(&file, 0o644);
            (home, qssh_dir, file)
        };
        let refusal = |answer: Result<Vec<AuthorizedKey>>| answer.err().map(|e| e.to_string());

        account("good");
        assert_eq!(mgr.load_user_keys("good").await.unwrap().len(), 1);

        // Whoever may write the directory can put another file under the name.
        for (user, bits) in [("anyonedir", 0o777), ("groupdir", 0o775)] {
            let (_, qssh_dir, _) = account(user);
            mode(&qssh_dir, bits);
            let why = refusal(mgr.load_user_keys(user).await);
            assert!(
                why.is_some_and(|e| e.contains("directory") && e.contains("may be written")),
                "a key file in a directory of mode {bits:o} was read"
            );
        }

        // And whoever may write the home can replace the directory.
        let (home, _, _) = account("openhome");
        mode(&home, 0o775);
        let why = refusal(mgr.load_user_keys("openhome").await);
        assert!(why.is_some_and(|e| e.contains("directory")), "a key file in an open home was read");

        // A link to a file elsewhere is judged by where the file is.
        let (home, _, file) = account("linked");
        let elsewhere = dir.path().join("shared");
        std::fs::create_dir(&elsewhere).unwrap();
        mode(&elsewhere, 0o777);
        std::fs::rename(&file, elsewhere.join("keys")).unwrap();
        std::os::unix::fs::symlink(elsewhere.join("keys"), &file).unwrap();
        let why = refusal(mgr.load_user_keys("linked").await);
        assert!(why.is_some_and(|e| e.contains("shared")), "a link into an open directory was followed");
        // Inside the home it is as good as the file itself.
        std::fs::rename(elsewhere.join("keys"), home.join("keys")).unwrap();
        std::fs::remove_file(&file).unwrap();
        std::os::unix::fs::symlink(home.join("keys"), &file).unwrap();
        assert_eq!(mgr.load_user_keys("linked").await.unwrap().len(), 1);
    }

    /// The directories the file is named through count as much as those it
    /// is in. Whoever may write `.qssh` can make `authorized_keys` a link to
    /// another file of the account's, one that is in directories in order:
    /// judged only by where that file is, the directory that let them do it
    /// would never be looked at.
    #[tokio::test]
    async fn a_link_in_a_directory_others_may_write_is_not_followed() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let mgr = AuthorizedKeysManager::new(dir.path().to_path_buf());
        let mode = |path: &Path, mode: u32| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap()
        };
        // An account whose key file is a link to a file elsewhere in its home.
        let account = |user: &str, directory_mode: u32| {
            let home = dir.path().join(user);
            let qssh_dir = home.join(".qssh");
            std::fs::create_dir_all(&qssh_dir).unwrap();
            mode(&home, 0o755);
            let elsewhere = home.join("keys-kept-elsewhere");
            std::fs::write(&elsewhere, "qssh-falcon512 AAAA user@host\n").unwrap();
            mode(&elsewhere, 0o644);
            std::os::unix::fs::symlink(&elsewhere, qssh_dir.join("authorized_keys")).unwrap();
            mode(&qssh_dir, directory_mode);
        };

        account("linkclosed", 0o700);
        assert_eq!(mgr.load_user_keys("linkclosed").await.unwrap().len(), 1);

        for (user, bits) in [("linkopen", 0o777), ("linkgroup", 0o775)] {
            account(user, bits);
            let why = mgr.load_user_keys(user).await.err().map(|e| e.to_string());
            assert!(
                why.is_some_and(|e| e.contains(".qssh") && e.contains("may be written")),
                "a link in a directory of mode {bits:o} was followed"
            );
        }
    }

    #[test]
    fn test_parse_simple_key() {
        let mgr = AuthorizedKeysManager::new(PathBuf::from("/tmp"));
        let line = "qssh-falcon512 AAAAB3NzaC1yc2EAAAADAQABAAABAQC... user@host";

        let key = mgr.parse_key_line(line).unwrap();
        assert_eq!(key.key_type, "qssh-falcon512");
        assert_eq!(key.comment.as_deref(), Some("user@host"));
    }

    /// A line's restrictions are read and come back with the key. A line
    /// whose restrictions cannot all be enforced authorizes nobody: a key is
    /// never let in with fewer restrictions than its line asks for.
    #[test]
    fn a_key_line_carries_its_restrictions_or_authorizes_nobody() {
        let mgr = AuthorizedKeysManager::new(PathBuf::from("/tmp"));
        let key = mgr
            .parse_key_line("command=\"/bin/date -u\",no-pty qssh-falcon512 AAAA backup@host")
            .unwrap();
        assert_eq!(key.key_type, "qssh-falcon512");
        assert_eq!(key.key_data, "AAAA");
        assert_eq!(key.comment.as_deref(), Some("backup@host"));
        assert_eq!(key.restrictions.forced_command.as_deref(), Some("/bin/date -u"));
        assert!(!key.restrictions.pty && key.restrictions.port_forwarding);

        let key = mgr.parse_key_line("restrict qssh-falcon512 AAAA").unwrap();
        assert!(!key.restrictions.pty && !key.restrictions.port_forwarding);
        assert!(mgr.parse_key_line("qssh-falcon512 AAAA user@host").unwrap().restrictions.is_none());

        for line in [
            "environment=\"PATH=/tmp\" qssh-falcon512 AAAA user@host",
            "permitopen=\"host:80\",no-pty qssh-falcon512 AAAA user@host",
            "no-pty,made-up qssh-falcon512 AAAA user@host",
            "command=\"never closed qssh-falcon512 AAAA user@host",
            "from=\"backup.example.com\" qssh-falcon512 AAAA user@host",
            "no-pty ssh-ed25519 AAAA user@host",
            "no-pty",
        ] {
            assert!(mgr.parse_key_line(line).is_none(), "{line:?} was accepted");
        }
    }

    #[tokio::test]
    async fn the_line_that_lets_a_key_in_is_the_first_whose_from_holds_the_source() {
        use base64::Engine;
        let b64 = base64::engine::general_purpose::STANDARD;
        let (key, other, unenforced) = (vec![1u8; 40], vec![2u8; 40], vec![3u8; 40]);
        let dir = tempfile::tempdir().unwrap();
        let qssh_dir = dir.path().join("alice").join(".qssh");
        std::fs::create_dir_all(&qssh_dir).unwrap();
        std::fs::write(
            qssh_dir.join("authorized_keys"),
            format!(
                "from=\"10.0.0.0/8\",command=\"/bin/inside\" qssh-falcon512 {k} inside\n\
                 from=\"192.168.1.8\",no-pty qssh-falcon512 {k} house\n\
                 from=\"203.0.113.0/24\" qssh-falcon512 {o} other\n\
                 environment=\"A=b\" qssh-falcon512 {u} unenforced\n",
                k = b64.encode(&key),
                o = b64.encode(&other),
                u = b64.encode(&unenforced),
            ),
        )
        .unwrap();
        let mgr = AuthorizedKeysManager::new(dir.path().to_path_buf());
        let from = |addr: &str| Some(addr.parse::<std::net::IpAddr>().unwrap());
        let find = |k: Vec<u8>, source| {
            let mgr = &mgr;
            async move { mgr.verify_public_key("alice", PqAlgorithm::Falcon512, &k, source).await.unwrap() }
        };

        let line = find(key.clone(), from("10.1.2.3")).await.unwrap();
        assert_eq!(line.restrictions.forced_command.as_deref(), Some("/bin/inside"));
        let line = find(key.clone(), from("192.168.1.8")).await.unwrap();
        assert!(line.restrictions.forced_command.is_none() && !line.restrictions.pty);
        // From anywhere else, and from an address nobody could read: refused.
        assert!(find(key.clone(), from("192.168.1.9")).await.is_none());
        assert!(find(key.clone(), None).await.is_none());
        assert!(find(other.clone(), from("10.1.2.3")).await.is_none());
        assert!(find(other, from("203.0.113.77")).await.is_some());
        // A restriction that is not enforced: the key is not let in at all.
        assert!(find(unenforced, from("10.1.2.3")).await.is_none());
    }

    #[test]
    fn test_argon2id_hash_and_verify() {
        let phc = hash_password_argon2id("test-password-2026").unwrap();
        assert!(phc.starts_with("$argon2id$"));
        assert!(verify_password_argon2id("test-password-2026", &phc));
        assert!(!verify_password_argon2id("wrong-password", &phc));
    }

    #[test]
    fn test_argon2id_unique_salts() {
        let h1 = hash_password_argon2id("same-password").unwrap();
        let h2 = hash_password_argon2id("same-password").unwrap();
        // Different salts produce different PHC strings
        assert_ne!(h1, h2);
        // Both still verify
        assert!(verify_password_argon2id("same-password", &h1));
        assert!(verify_password_argon2id("same-password", &h2));
    }

    #[test]
    fn test_legacy_sha3_still_works() {
        let legacy = hash_password_sha3("old-password");
        // Legacy hashes are 64-char hex (SHA3-256)
        assert_eq!(legacy.len(), 64);
        assert!(!legacy.starts_with("$argon2id$"));
    }

    #[test]
    fn test_hash_password_public_api_returns_argon2id() {
        let h = hash_password("new-password");
        assert!(h.starts_with("$argon2id$"));
    }

    #[tokio::test]
    async fn test_password_manager_argon2id() {
        let dir = std::env::temp_dir().join("qssh_test_argon2id");
        let _ = std::fs::create_dir_all(&dir);
        let pw_file = dir.join("passwords");
        let _ = std::fs::write(&pw_file, "");

        let mgr = PasswordAuthManager::new(pw_file.clone());
        mgr.set_password("alice", "quantum-secure!").await.unwrap();

        // Reload and verify
        let mgr2 = PasswordAuthManager::new(pw_file.clone());
        mgr2.load_passwords().await.unwrap();
        assert!(mgr2.verify_password("alice", "quantum-secure!").await.unwrap());
        assert!(!mgr2.verify_password("alice", "wrong").await.unwrap());
        assert!(!mgr2.verify_password("bob", "quantum-secure!").await.unwrap());

        // Verify file contains Argon2id PHC string
        let content = std::fs::read_to_string(&pw_file).unwrap();
        assert!(content.contains("$argon2id$"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn test_legacy_sha3_auto_upgrade() {
        let dir = std::env::temp_dir().join("qssh_test_upgrade");
        let _ = std::fs::create_dir_all(&dir);
        let pw_file = dir.join("passwords");

        // Write a legacy SHA3-256 hash
        let legacy_hash = hash_password_sha3("old-password");
        std::fs::write(&pw_file, format!("bob:{}\n", legacy_hash)).unwrap();

        let mgr = PasswordAuthManager::new(pw_file.clone());
        mgr.load_passwords().await.unwrap();

        // Verify with legacy hash works
        assert!(mgr.verify_password("bob", "old-password").await.unwrap());

        // After successful login, file should now contain Argon2id
        let content = std::fs::read_to_string(&pw_file).unwrap();
        assert!(content.contains("$argon2id$"), "Password should have been auto-upgraded");

        let _ = std::fs::remove_dir_all(&dir);
    }
}