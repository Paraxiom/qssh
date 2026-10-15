//! Known Hosts Management
//!
//! Handles verification and storage of host keys for TOFU (Trust On First Use)

use std::path::PathBuf;
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use crate::{Result, QsshError, PqAlgorithm};
use sha2::{Sha256, Digest};
use hmac::{Hmac, Mac};
use sha1::Sha1;
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use chrono::{DateTime, Utc};
use serde::{Serialize, Deserialize};

/// Known hosts database
pub struct KnownHosts {
    /// Path to known_hosts file
    file_path: PathBuf,
    /// In-memory cache of host entries
    entries: HashMap<String, Vec<HostKey>>,
    /// Strict host key checking mode
    _strict_checking: bool,
}

/// A host key entry
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostKey {
    /// Hostname or IP address (may include wildcards)
    pub hostname: String,
    /// Port number (if non-standard)
    pub port: Option<u16>,
    /// Key algorithm (Falcon, SPHINCS+, etc.)
    pub algorithm: PqAlgorithm,
    /// The actual public key
    pub public_key: Vec<u8>,
    /// SHA256 fingerprint of the key
    pub fingerprint: String,
    /// Comments (e.g., date added)
    pub comment: Option<String>,
    /// When this entry was added
    pub added_at: DateTime<Utc>,
    /// Certificate authority key (if CA-signed)
    pub ca_key: bool,
    /// Revoked key marker
    pub revoked: bool,
}

/// Result of host key verification
#[derive(Debug, Clone)]
pub enum VerificationResult {
    /// Key matches known host
    Known,
    /// Host not in database (first connection)
    Unknown,
    /// Key doesn't match known host (potential MITM)
    Changed {
        old_fingerprint: String,
        new_fingerprint: String,
    },
    /// Key is explicitly revoked
    Revoked,
}

impl KnownHosts {
    /// Create new known hosts manager
    pub fn new(file_path: PathBuf, strict_checking: bool) -> Result<Self> {
        let mut known_hosts = Self {
            file_path,
            entries: HashMap::new(),
            _strict_checking: strict_checking,
        };

        // Load existing entries
        known_hosts.load()?;

        Ok(known_hosts)
    }

    /// Load known hosts from file
    pub fn load(&mut self) -> Result<()> {
        if !self.file_path.exists() {
            // Create file if it doesn't exist
            self.ensure_file_exists()?;
            return Ok(());
        }

        let file = fs::File::open(&self.file_path)
            .map_err(|e| QsshError::Config(format!("Failed to open known_hosts: {}", e)))?;

        let reader = BufReader::new(file);

        for (lineno, line) in reader.lines().enumerate() {
            let line = line.map_err(|e| QsshError::Config(format!("Failed to read known_hosts: {}", e)))?;

            // Skip comments and empty lines
            if line.trim().is_empty() || line.trim_start().starts_with('#') {
                continue;
            }

            // Parse host key entry
            match self.parse_line(&line) {
                Ok(entry) => {
                    let hostname = entry.hostname.clone();
                    self.entries.entry(hostname)
                        .or_default()
                        .push(entry);
                }
                Err(e) => log::warn!(
                    "{}:{}: ignoring unreadable known_hosts line ({})",
                    self.file_path.display(),
                    lineno + 1,
                    e
                ),
            }
        }

        Ok(())
    }

    /// The name a host is recorded under: `host` for port 22, `[host]:port`
    /// otherwise (the OpenSSH convention). Lookups, additions and the file
    /// all use this form, so an entry reads back under the name it was
    /// written with.
    pub fn host_key_name(hostname: &str, port: u16) -> String {
        if port == 22 {
            hostname.to_string()
        } else {
            format!("[{}]:{}", hostname, port)
        }
    }

    /// `~/.qssh/known_hosts`
    pub fn default_path() -> PathBuf {
        let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
        PathBuf::from(home).join(".qssh").join("known_hosts")
    }

    /// Parse a known_hosts line
    fn parse_line(&self, line: &str) -> Result<HostKey> {
        // Format: [markers] hostname [port] algorithm base64-key [comment]
        // Example: @revoked example.com falcon512 AAAAB3Nza... Added 2024-01-01

        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 3 {
            return Err(QsshError::Config("Invalid known_hosts line".into()));
        }

        let mut idx = 0;
        let mut revoked = false;
        let mut ca_key = false;

        // Check for markers
        if parts[idx].starts_with('@') {
            match parts[idx] {
                "@revoked" => revoked = true,
                "@cert-authority" => ca_key = true,
                other => {
                    return Err(QsshError::Config(format!("Unknown marker {}", other)));
                }
            }
            idx += 1;
        }

        if parts.len() < idx + 3 {
            return Err(QsshError::Config("Invalid known_hosts line".into()));
        }

        // Host pattern, kept as written (`[host]:port` for other ports than
        // 22), except that `[host]:22` is recorded as `host`.
        let token = parts[idx];
        let mut port = None;
        let mut hostname = token.to_string();
        if let Some(rest) = token.strip_prefix('[') {
            if let Some((host, p)) = rest.split_once("]:") {
                if let Ok(p) = p.parse::<u16>() {
                    port = Some(p);
                    if p == 22 {
                        hostname = host.to_string();
                    }
                }
            }
        }
        idx += 1;

        // Parse algorithm
        let algorithm = match parts[idx] {
            "falcon512" => PqAlgorithm::Falcon512,
            "falcon1024" => PqAlgorithm::Falcon1024,
            "sphincs+" | "sphincsplus" => PqAlgorithm::SphincsPlus,
            // Legacy/deprecated algorithms - warn but continue
            "kyber512" | "kyber768" | "kyber1024" => {
                log::warn!("Deprecated Kyber algorithm '{}' detected in known_hosts. Using Falcon512 instead.", parts[idx]);
                PqAlgorithm::Falcon512
            },
            _ => return Err(QsshError::Config(format!("Unknown algorithm: {}", parts[idx]))),
        };
        idx += 1;

        // Parse base64-encoded key
        let public_key = BASE64.decode(parts[idx])
            .map_err(|e| QsshError::Config(format!("Invalid base64 key: {}", e)))?;
        idx += 1;

        // Remaining parts are comment
        let comment = if idx < parts.len() {
            Some(parts[idx..].join(" "))
        } else {
            None
        };

        // Generate fingerprint
        let fingerprint = Self::generate_fingerprint(&public_key);

        Ok(HostKey {
            hostname,
            port,
            algorithm,
            public_key,
            fingerprint,
            comment,
            added_at: Utc::now(),
            ca_key,
            revoked,
        })
    }

    /// Verify a host key.
    ///
    /// Every entry whose pattern matches the host (exact name, wildcard or
    /// hashed name) is considered. The key is `Revoked` if a matching
    /// `@revoked` line lists it, `Known` if a matching entry lists it, and
    /// `Changed` if matching entries exist but none lists it, whatever their
    /// algorithm: a host with a pinned key never silently gains another.
    /// `@cert-authority` lines are ignored (host certificates are not
    /// supported).
    pub fn verify(&self, hostname: &str, port: u16, algorithm: PqAlgorithm, public_key: &[u8]) -> VerificationResult {
        let name = Self::host_key_name(hostname, port);
        let matching: Vec<&HostKey> = self
            .entries
            .iter()
            .filter(|(pattern, _)| self.matches_pattern(&name, pattern))
            .flat_map(|(_, entries)| entries.iter())
            .collect();

        if matching.iter().any(|e| e.revoked && e.public_key == public_key) {
            return VerificationResult::Revoked;
        }

        let pins: Vec<&HostKey> = matching
            .into_iter()
            .filter(|e| !e.revoked && !e.ca_key)
            .collect();
        if pins.iter().any(|e| e.algorithm == algorithm && e.public_key == public_key) {
            return VerificationResult::Known;
        }
        if let Some(pinned) = pins.first() {
            return VerificationResult::Changed {
                old_fingerprint: pinned.fingerprint.clone(),
                new_fingerprint: Self::generate_fingerprint(public_key),
            };
        }

        VerificationResult::Unknown
    }

    /// Add a new host key
    pub fn add(&mut self, hostname: &str, port: u16, algorithm: PqAlgorithm, public_key: Vec<u8>) -> Result<()> {
        let lookup_key = Self::host_key_name(hostname, port);

        let entry = HostKey {
            hostname: lookup_key.clone(),
            port: if port != 22 { Some(port) } else { None },
            algorithm,
            public_key: public_key.clone(),
            fingerprint: Self::generate_fingerprint(&public_key),
            comment: Some(format!("Added {}", Utc::now().format("%Y-%m-%d"))),
            added_at: Utc::now(),
            ca_key: false,
            revoked: false,
        };

        // Add to memory
        self.entries.entry(lookup_key)
            .or_default()
            .push(entry.clone());

        // Append to file
        self.append_entry(&entry)?;

        Ok(())
    }

    /// Remove a host key
    pub fn remove(&mut self, hostname: &str, port: u16) -> Result<()> {
        let lookup_key = Self::host_key_name(hostname, port);

        self.entries.remove(&lookup_key);
        self.save()?;

        Ok(())
    }

    /// Mark a key as revoked
    pub fn revoke(&mut self, hostname: &str, port: u16, fingerprint: &str) -> Result<()> {
        let lookup_key = Self::host_key_name(hostname, port);

        if let Some(entries) = self.entries.get_mut(&lookup_key) {
            for entry in entries {
                if entry.fingerprint == fingerprint {
                    entry.revoked = true;
                    self.save()?;
                    return Ok(());
                }
            }
        }

        Err(QsshError::Config("Host key not found".into()))
    }

    /// Save all entries to file
    fn save(&self) -> Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .truncate(true)
            .create(true)
            .open(&self.file_path)
            .map_err(|e| QsshError::Config(format!("Failed to save known_hosts: {}", e)))?;

        // Write header
        writeln!(file, "# QSSH Known Hosts File")?;
        writeln!(file, "# Format: [markers] hostname algorithm base64-key [comment]")?;
        writeln!(file, "#")?;

        // Write entries
        for entries in self.entries.values() {
            for entry in entries {
                self.write_entry(&mut file, entry)?;
            }
        }

        Ok(())
    }

    /// Append a single entry to file
    fn append_entry(&self, entry: &HostKey) -> Result<()> {
        let mut file = OpenOptions::new()
            .append(true)
            .create(true)
            .open(&self.file_path)
            .map_err(|e| QsshError::Config(format!("Failed to append to known_hosts: {}", e)))?;

        self.write_entry(&mut file, entry)?;
        Ok(())
    }

    /// Write a single entry
    fn write_entry(&self, file: &mut fs::File, entry: &HostKey) -> Result<()> {
        let mut line = String::new();

        // Add markers
        if entry.revoked {
            line.push_str("@revoked ");
        } else if entry.ca_key {
            line.push_str("@cert-authority ");
        }

        // Add hostname
        line.push_str(&entry.hostname);
        line.push(' ');

        // Add algorithm
        let algo_str = match entry.algorithm {
            PqAlgorithm::Falcon512 => "falcon512",
            PqAlgorithm::Falcon1024 => "falcon1024",
            PqAlgorithm::SphincsPlus => "sphincs+",
        };
        line.push_str(algo_str);
        line.push(' ');

        // Add base64-encoded key
        line.push_str(&BASE64.encode(&entry.public_key));

        // Add comment if present
        if let Some(ref comment) = entry.comment {
            line.push(' ');
            line.push_str(comment);
        }

        writeln!(file, "{}", line)?;
        Ok(())
    }

    /// Generate SHA256 fingerprint of a public key
    pub fn generate_fingerprint(public_key: &[u8]) -> String {
        let mut hasher = Sha256::new();
        hasher.update(public_key);
        let hash = hasher.finalize();

        // Format as SHA256:base64
        format!("SHA256:{}", BASE64.encode(hash))
    }

    /// Check if a host name (as given by [`KnownHosts::host_key_name`])
    /// matches a known_hosts host field: a comma-separated list of patterns
    /// with `*` and `?` wildcards and `!` negation, or one hashed name.
    fn matches_pattern(&self, hostname: &str, pattern: &str) -> bool {
        // OpenSSH hashed hostname format: |1|<base64-salt>|<base64-hash>
        // The hash is HMAC-SHA1(salt, hostname). We recompute and compare.
        // (Only read, for files carried over; qssh never writes hashed names.)
        if let Some(remainder) = pattern.strip_prefix("|1|") {
            if let Some(sep) = remainder.find('|') {
                let salt_b64 = &remainder[..sep];
                let hash_b64 = &remainder[sep + 1..];
                if let (Ok(salt), Ok(expected_hash)) = (BASE64.decode(salt_b64), BASE64.decode(hash_b64)) {
                    if let Ok(mut mac) = Hmac::<Sha1>::new_from_slice(&salt) {
                        mac.update(hostname.as_bytes());
                        let computed = mac.finalize().into_bytes();
                        return computed.as_slice() == expected_hash.as_slice();
                    }
                }
            }
            return false;
        }

        let mut matched = false;
        for item in pattern.split(',') {
            if let Some(negated) = item.strip_prefix('!') {
                if glob_match(negated, hostname) {
                    return false;
                }
            } else if glob_match(item, hostname) {
                matched = true;
            }
        }
        matched
    }

    /// Ensure known_hosts file exists with proper permissions
    fn ensure_file_exists(&self) -> Result<()> {
        if let Some(parent) = self.file_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| QsshError::Config(format!("Failed to create known_hosts directory: {}", e)))?;
        }

        if !self.file_path.exists() {
            fs::File::create(&self.file_path)
                .map_err(|e| QsshError::Config(format!("Failed to create known_hosts file: {}", e)))?;

            // Set permissions to 600 (owner read/write only)
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let metadata = fs::metadata(&self.file_path)?;
                let mut permissions = metadata.permissions();
                permissions.set_mode(0o600);
                fs::set_permissions(&self.file_path, permissions)?;
            }
        }

        Ok(())
    }

    /// Interactive prompt for unknown host
    pub fn prompt_unknown_host(&self, hostname: &str, fingerprint: &str) -> Result<bool> {
        println!("The authenticity of host '{}' can't be established.", hostname);
        println!("Post-quantum key fingerprint is {}.", fingerprint);
        print!("Are you sure you want to continue connecting (yes/no/[fingerprint])? ");
        std::io::stdout().flush()?;

        let mut input = String::new();
        std::io::stdin().read_line(&mut input)?;

        match input.trim().to_lowercase().as_str() {
            "yes" => Ok(true),
            "no" => Ok(false),
            fp if fp == fingerprint => Ok(true),
            _ => Ok(false),
        }
    }
}

/// Case-insensitive glob match with `*` (any run) and `?` (one character).
fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.to_lowercase().chars().collect();
    let t: Vec<char> = text.to_lowercase().chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star: Option<(usize, usize)> = None;
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some((pi, ti));
            pi += 1;
        } else if let Some((sp, st)) = star {
            pi = sp + 1;
            ti = st + 1;
            star = Some((sp, st + 1));
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn test_fingerprint_generation() {
        let key1 = vec![1, 2, 3, 4, 5];
        let key2 = vec![1, 2, 3, 4, 5];
        let key3 = vec![5, 4, 3, 2, 1];

        let fp1 = KnownHosts::generate_fingerprint(&key1);
        let fp2 = KnownHosts::generate_fingerprint(&key2);
        let fp3 = KnownHosts::generate_fingerprint(&key3);

        assert_eq!(fp1, fp2);
        assert_ne!(fp1, fp3);
        assert!(fp1.starts_with("SHA256:"));
    }

    #[tokio::test]
    async fn test_known_hosts_operations() {
        let temp_dir = TempDir::new().unwrap();
        let known_hosts_path = temp_dir.path().join("known_hosts");

        let mut known_hosts = KnownHosts::new(known_hosts_path, true).unwrap();

        // Test adding a host
        let key = vec![1, 2, 3, 4, 5];
        known_hosts.add("example.com", 22, PqAlgorithm::Falcon512, key.clone()).unwrap();

        // Test verification
        let result = known_hosts.verify("example.com", 22, PqAlgorithm::Falcon512, &key);
        assert!(matches!(result, VerificationResult::Known));

        // Test unknown host
        let result = known_hosts.verify("unknown.com", 22, PqAlgorithm::Falcon512, &key);
        assert!(matches!(result, VerificationResult::Unknown));

        // Test changed key
        let different_key = vec![5, 4, 3, 2, 1];
        let result = known_hosts.verify("example.com", 22, PqAlgorithm::Falcon512, &different_key);
        assert!(matches!(result, VerificationResult::Changed { .. }));
    }

    #[test]
    fn test_pattern_matching() {
        let temp_dir = TempDir::new().unwrap();
        let known_hosts_path = temp_dir.path().join("known_hosts");
        let known_hosts = KnownHosts::new(known_hosts_path, true).unwrap();

        assert!(known_hosts.matches_pattern("example.com", "example.com"));
        assert!(known_hosts.matches_pattern("sub.example.com", "*.example.com"));
        assert!(known_hosts.matches_pattern("anything", "*"));
        assert!(!known_hosts.matches_pattern("example.org", "*.example.com"));
        // `*.example.com` used to be a suffix test that matched this name.
        assert!(!known_hosts.matches_pattern("evilexample.com", "*.example.com"));
        assert!(known_hosts.matches_pattern("[h.example.com]:2222", "[*.example.com]:2222"));
        assert!(!known_hosts.matches_pattern("[h.example.com]:2223", "[*.example.com]:2222"));
        assert!(known_hosts.matches_pattern("b", "a,b,c"));
        assert!(!known_hosts.matches_pattern("bad.example.com", "*.example.com,!bad.example.com"));
        assert!(known_hosts.matches_pattern("h1", "h?"));
        assert!(!known_hosts.matches_pattern("h10", "h?"));
    }

    /// Entries for ports other than 22 must read back under the name they
    /// were written with. Before, `add` wrote `[host]:port` but `load` keyed
    /// the entry by `host`, so after a restart a changed key on such a port
    /// looked unknown (and trust on first use would have pinned it).
    #[test]
    fn non_default_port_entries_survive_a_reload() {
        let temp_dir = TempDir::new().unwrap();
        let path = temp_dir.path().join("known_hosts");
        let key = vec![1u8, 2, 3, 4, 5];
        let other = vec![9u8, 9, 9];
        {
            let mut kh = KnownHosts::new(path.clone(), true).unwrap();
            kh.add("server.example", 22222, PqAlgorithm::Falcon512, key.clone()).unwrap();
        }
        let kh = KnownHosts::new(path.clone(), true).unwrap();
        assert!(matches!(
            kh.verify("server.example", 22222, PqAlgorithm::Falcon512, &key),
            VerificationResult::Known
        ));
        assert!(matches!(
            kh.verify("server.example", 22222, PqAlgorithm::Falcon512, &other),
            VerificationResult::Changed { .. }
        ));
        // Another port of the same host is another entry.
        assert!(matches!(
            kh.verify("server.example", 2222, PqAlgorithm::Falcon512, &key),
            VerificationResult::Unknown
        ));
        let content = std::fs::read_to_string(&path).unwrap();
        assert!(content.contains("[server.example]:22222 falcon512 "));
    }

    #[test]
    fn a_pinned_key_of_another_algorithm_still_counts_as_changed() {
        let temp_dir = TempDir::new().unwrap();
        let path = temp_dir.path().join("known_hosts");
        std::fs::write(&path, format!("[h]:22222 sphincs+ {}\n", BASE64.encode([5u8; 32]))).unwrap();
        let kh = KnownHosts::new(path, true).unwrap();
        assert!(matches!(
            kh.verify("h", 22222, PqAlgorithm::Falcon512, &[1u8; 897]),
            VerificationResult::Changed { .. }
        ));
    }

    #[test]
    fn revoked_and_wildcard_entries() {
        let temp_dir = TempDir::new().unwrap();
        let path = temp_dir.path().join("known_hosts");
        let good = [1u8; 8];
        let bad = [2u8; 8];
        std::fs::write(
            &path,
            format!(
                "[*.example.com]:22222 falcon512 {}\n@revoked * falcon512 {}\n",
                BASE64.encode(good),
                BASE64.encode(bad)
            ),
        )
        .unwrap();
        let kh = KnownHosts::new(path, true).unwrap();
        assert!(matches!(kh.verify("a.example.com", 22222, PqAlgorithm::Falcon512, &good), VerificationResult::Known));
        assert!(matches!(kh.verify("a.example.com", 22222, PqAlgorithm::Falcon512, &bad), VerificationResult::Revoked));
        assert!(matches!(kh.verify("other.org", 22222, PqAlgorithm::Falcon512, &bad), VerificationResult::Revoked));
        assert!(matches!(
            kh.verify("a.example.com", 22222, PqAlgorithm::Falcon512, &[3u8; 8]),
            VerificationResult::Changed { .. }
        ));
        assert!(matches!(kh.verify("other.org", 22222, PqAlgorithm::Falcon512, &good), VerificationResult::Unknown));
    }

    #[test]
    fn test_hashed_hostname_matching() {
        let temp_dir = TempDir::new().unwrap();
        let known_hosts_path = temp_dir.path().join("known_hosts");
        let known_hosts = KnownHosts::new(known_hosts_path, true).unwrap();

        // Generate a known hashed hostname entry the same way OpenSSH does:
        // HMAC-SHA1(salt, hostname) then encode both as base64 in |1|<salt>|<hash>
        use hmac::{Hmac, Mac};
        use sha1::Sha1;

        let hostname = "github.com";
        let salt = b"test-salt-value!"; // 16 bytes

        let mut mac = Hmac::<Sha1>::new_from_slice(salt).unwrap();
        mac.update(hostname.as_bytes());
        let hash = mac.finalize().into_bytes();

        let salt_b64 = BASE64.encode(salt);
        let hash_b64 = BASE64.encode(hash);
        let pattern = format!("|1|{}|{}", salt_b64, hash_b64);

        // Correct hostname should match
        assert!(known_hosts.matches_pattern("github.com", &pattern));
        // Wrong hostname should not match
        assert!(!known_hosts.matches_pattern("gitlab.com", &pattern));
        // Partial hostname should not match
        assert!(!known_hosts.matches_pattern("github.com.evil.org", &pattern));
    }

    #[test]
    fn test_hashed_hostname_malformed_patterns() {
        let temp_dir = TempDir::new().unwrap();
        let known_hosts_path = temp_dir.path().join("known_hosts");
        let known_hosts = KnownHosts::new(known_hosts_path, true).unwrap();

        // Missing second separator
        assert!(!known_hosts.matches_pattern("host", "|1|onlyonepart"));
        // Invalid base64
        assert!(!known_hosts.matches_pattern("host", "|1|!!!invalid|!!!invalid"));
        // Empty salt and hash
        assert!(!known_hosts.matches_pattern("host", "|1||"));
    }
}