//! QSSH Server Daemon - Quantum-secure SSH server

use clap::Parser;
use qssh::server::{QsshServer, QsshServerConfig};
use std::process;
use std::path::PathBuf;
use tokio::fs;
use base64::Engine;
use serde::Deserialize;
use std::io::Write;

/// QKD configuration loaded from file
#[derive(Debug, Deserialize)]
struct QkdFileConfig {
    /// QKD API endpoint URL
    endpoint: Option<String>,
    /// Path to client certificate
    cert_path: Option<String>,
    /// Path to client private key
    key_path: Option<String>,
    /// Path to CA certificate
    ca_path: Option<String>,
    /// Request timeout in milliseconds
    _timeout_ms: Option<u64>,
    /// Minimum entropy threshold
    _min_entropy: Option<f64>,
}

#[derive(Parser, Debug)]
#[clap(name = "qsshd")]
#[clap(about = "Quantum-Secure Shell Daemon - Accept quantum-secure remote connections")]
#[clap(version = env!("CARGO_PKG_VERSION"))]
struct Args {
    /// Address to listen on
    #[clap(short, long, default_value = "127.0.0.1:4242")]
    listen: String,
    
    /// Generate host keys and exit
    #[clap(long)]
    generate_keys: bool,
    
    /// Host key file
    #[clap(long, default_value = "/etc/qssh/host_key")]
    host_key: PathBuf,
    
    /// Authorized keys file
    #[clap(long, default_value = "/etc/qssh/authorized_keys")]
    authorized_keys: PathBuf,

    /// CA public keys trusted to sign user certificates, one per line
    /// (`qssh-falcon512 <base64>` or `qssh-sphincs+ <base64>`). Without this
    /// option, certificate login is refused.
    #[clap(long)]
    trusted_user_ca_keys: Option<PathBuf>,

    /// Maximum concurrent connections
    #[clap(long, default_value = "100")]
    max_connections: usize,

    /// Seconds a connection has to log in before it is closed
    #[clap(long, default_value = "120", value_name = "SECONDS")]
    login_grace_time: u64,

    /// Maximum connections that are logging in at the same time; one more
    /// is closed at once. (--max-connections counts those that have logged in.)
    #[clap(long, default_value = "100")]
    max_startups: usize,

    /// Maximum connections from one address (for IPv6: one /64) that are
    /// logging in at the same time
    #[clap(long, default_value = "10")]
    max_startups_per_source: usize,

    /// Refuse every login with a password. (Without this option an account
    /// may log in with a password only if `qssh-passwd` gave it one; the
    /// system's passwords are never read.)
    #[clap(long)]
    no_password_auth: bool,

    /// Who may reach a listener a client asks of this server (`qssh -R`):
    /// `no`, only this machine, whatever the client asks; `yes`, every
    /// machine that reaches this one; `clientspecified`, what the client
    /// asks. As OpenSSH's GatewayPorts.
    #[clap(long, default_value = "no", value_name = "no|yes|clientspecified")]
    gateway_ports: String,
    
    /// No effect on sessions yet: the address of a QKD key service is
    /// announced to clients, but no key from it is used. Sessions are
    /// post-quantum only.
    #[clap(long)]
    qkd: bool,
    
    /// The key service to announce with --qkd (see there)
    #[clap(long)]
    qkd_config: Option<PathBuf>,
    
    /// Verbose output
    #[clap(short, long)]
    verbose: bool,
    
    /// Daemonize (run in background)
    #[clap(short, long)]
    daemon: bool,

    /// PID file path (used with --daemon)
    #[clap(long, default_value = "/var/run/qsshd.pid")]
    pid_file: PathBuf,

    /// No effect, kept so that old command lines still run: the transport
    /// of fixed-size frames is not connected to any connection
    #[clap(long)]
    quantum_native: bool,

    /// No effect, kept so that old command lines still run
    #[clap(long)]
    classical: bool,
}

fn main() {
    let args = Args::parse();

    // Daemonize BEFORE starting the tokio runtime (fork is not thread-safe)
    if args.daemon {
        daemonize(&args.pid_file);
    }

    // Build and enter the tokio runtime after daemonization
    let rt = tokio::runtime::Runtime::new().expect("Failed to create tokio runtime");
    rt.block_on(async_main(args));
}

/// Unix double-fork daemonization.
///
/// 1. First fork  — parent exits, child continues
/// 2. setsid()    — new session, detach from controlling terminal
/// 3. Second fork — prevents reacquiring a terminal
/// 4. Redirect stdin/stdout/stderr to /dev/null
/// 5. Write PID file
fn daemonize(pid_file: &PathBuf) {
    use libc::{fork, setsid, _exit, STDIN_FILENO, STDOUT_FILENO, STDERR_FILENO};
    use std::fs::{File, OpenOptions};
    use std::os::unix::io::AsRawFd;

    // First fork
    let pid = unsafe { fork() };
    if pid < 0 {
        eprintln!("qsshd: first fork failed");
        process::exit(1);
    }
    if pid > 0 {
        // Parent exits
        unsafe { _exit(0) };
    }

    // Child: create new session
    if unsafe { setsid() } < 0 {
        eprintln!("qsshd: setsid failed");
        process::exit(1);
    }

    // Second fork (prevent reacquiring terminal)
    let pid = unsafe { fork() };
    if pid < 0 {
        eprintln!("qsshd: second fork failed");
        process::exit(1);
    }
    if pid > 0 {
        unsafe { _exit(0) };
    }

    // Redirect stdio to /dev/null
    if let Ok(devnull) = File::open("/dev/null") {
        let fd = devnull.as_raw_fd();
        unsafe {
            libc::dup2(fd, STDIN_FILENO);
            libc::dup2(fd, STDOUT_FILENO);
            libc::dup2(fd, STDERR_FILENO);
        }
    }

    // Write PID file
    if let Some(parent) = pid_file.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    match OpenOptions::new().write(true).create(true).truncate(true).open(pid_file) {
        Ok(mut f) => {
            let _ = writeln!(f, "{}", process::id());
        }
        Err(e) => {
            // Can't eprintln (stdio is /dev/null), just continue
            log::warn!("Failed to write PID file {:?}: {}", pid_file, e);
        }
    }
}

async fn async_main(args: Args) {
    // Initialize logging
    // Every record on one line, whatever a client put in it
    // (src/logline.rs): the log is read line by line, by people and by
    // qssh-guard.
    let default_level = if args.verbose { "debug" } else { "info" };
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or(default_level))
        .format(qssh::logline::format)
        .init();

    // Generate keys mode
    if args.generate_keys {
        if let Err(e) = generate_host_keys(&args.host_key, &args.listen).await {
            eprintln!("Failed to generate host keys: {}", e);
            process::exit(1);
        }
        println!("Host keys generated successfully at: {:?}", args.host_key);
        return;
    }

    // Create server configuration
    let mut config = match QsshServerConfig::new(&args.listen) {
        Ok(config) => config,
        Err(e) => {
            eprintln!("Failed to create server config: {}", e);
            process::exit(1);
        }
    };

    config.max_connections = args.max_connections;
    if args.login_grace_time == 0 || args.max_startups == 0 || args.max_startups_per_source == 0 {
        eprintln!("--login-grace-time, --max-startups and --max-startups-per-source must be at least 1");
        process::exit(1);
    }
    config.max_startups_per_source = args.max_startups_per_source;
    config.login_grace_time = std::time::Duration::from_secs(args.login_grace_time);
    config.max_startups = args.max_startups;

    // Determine transport type
    let quantum_native = !args.classical;
    config.quantum_native = quantum_native;

    // Load authorized keys
    if args.authorized_keys.exists() {
        match load_authorized_keys(&args.authorized_keys).await {
            Ok(keys) => {
                for (username, pubkey) in keys {
                    config.add_authorized_key(&username, pubkey);
                }
                // Said plainly, because the name of the option suggests
                // otherwise: nothing reads this list when a login is
                // decided (src/auth.rs, `load_user_keys`).
                log::warn!(
                    "{} key(s) listed in {:?}. This file does NOT decide logins: qsshd reads each \
                     account's own ~/.qssh/authorized_keys (or ~/.ssh/authorized_keys when the first \
                     does not exist). Removing a key from {:?} revokes nothing",
                    config.authorized_keys.len(),
                    args.authorized_keys,
                    args.authorized_keys
                );
            }
            Err(e) => {
                eprintln!("Failed to load authorized keys: {}", e);
                process::exit(1);
            }
        }
    } else {
        log::warn!("No authorized_keys file found at {:?}", args.authorized_keys);
    }

    // Certificate login: only CAs the administrator lists are trusted.
    match &args.trusted_user_ca_keys {
        Some(path) => match qssh::certificate::load_trusted_ca_keys(path) {
            Ok(keys) if keys.is_empty() => {
                eprintln!("No CA key found in {:?}; remove --trusted-user-ca-keys to disable certificate login", path);
                process::exit(1);
            }
            Ok(keys) => {
                log::info!("Certificate login: {} trusted user CA key(s) from {:?}", keys.len(), path);
                config.trusted_user_ca_keys = keys;
            }
            Err(e) => {
                eprintln!("Failed to load trusted user CA keys: {}", e);
                process::exit(1);
            }
        },
        None => log::info!("Certificate login disabled (no --trusted-user-ca-keys)"),
    }

    config.password_authentication = !args.no_password_auth;
    log::info!(
        "Password login: {}",
        if config.password_authentication {
            "for the accounts qssh-passwd gave a password"
        } else {
            "refused (--no-password-auth)"
        }
    );
    config.gateway_ports = match args.gateway_ports.parse() {
        Ok(setting) => setting,
        Err(e) => {
            eprintln!("--gateway-ports {}", e);
            process::exit(1);
        }
    };
    if config.gateway_ports != qssh::server::GatewayPorts::No {
        log::warn!(
            "Listeners asked by clients may be reached from other machines (--gateway-ports {})",
            args.gateway_ports
        );
    }

    // Host key: the server's persistent identity. Every handshake is signed
    // with it and clients pin it, so there is no ephemeral fallback.
    if !args.host_key.exists() {
        eprintln!(
            "No host key at {:?}. Clients pin the server's host key, so qsshd needs a persistent one.\n\
             Create it with: qsshd --generate-keys --host-key {}",
            args.host_key,
            args.host_key.display()
        );
        process::exit(1);
    }
    match load_host_key(&args.host_key).await {
        Ok(host_key) => {
            log::info!("Loaded host key from {:?}", args.host_key);
            log::info!(
                "Host key fingerprint (Falcon-512): {}",
                qssh::known_hosts::KnownHosts::generate_fingerprint(&host_key.falcon_pk)
            );
            config.host_key = std::sync::Arc::new(host_key);
        }
        Err(e) => {
            log::error!("Failed to load host key from {:?}: {}", args.host_key, e);
            log::error!(
                "This is not a qsshd host key (a key made by qssh-keygen, for example, is \
                 refused). Move the file aside \
                 (e.g. `mv {0} {0}.pre-0.6.0`), then run `qsshd --generate-keys --host-key {0}` \
                 (the packaged service does this on start when the file is absent). \
                 --generate-keys never overwrites an existing file.",
                args.host_key.display()
            );
            process::exit(1);
        }
    }

    if args.qkd {
        log::warn!(
            "--qkd: the key service's address is announced to clients, but no key from it is used: \
             sessions are post-quantum only"
        );
        config.qkd_enabled = true;

        if let Some(qkd_config_path) = &args.qkd_config {
            match load_qkd_config(qkd_config_path).await {
                Ok(qkd_cfg) => {
                    log::info!("Loaded QKD configuration from {:?}", qkd_config_path);
                    if let Some(endpoint) = qkd_cfg.endpoint {
                        config.qkd_endpoint = Some(endpoint);
                    }
                    if let Some(cert_path) = qkd_cfg.cert_path {
                        config.qkd_cert_path = Some(cert_path);
                    }
                    if let Some(key_path) = qkd_cfg.key_path {
                        config.qkd_key_path = Some(key_path);
                    }
                    if let Some(ca_path) = qkd_cfg.ca_path {
                        config.qkd_ca_path = Some(ca_path);
                    }
                }
                Err(e) => {
                    log::error!("Failed to load QKD config from {:?}: {}", qkd_config_path, e);
                    process::exit(1);
                }
            }
        } else {
            log::error!("QKD enabled but no config file specified (--qkd-config). Cannot start.");
            process::exit(1);
        }
    }

    if args.daemon {
        log::info!("Running as daemon (PID {})", process::id());
    }

    // Create and start server
    let server = QsshServer::new(config);

    log::info!("Starting QSSH server on {}", args.listen);
    // What a connection really uses (src/handshake.rs, src/transport/mod.rs).
    // Until 0.6.0 these lines named SPHINCS+, which no handshake uses, and a
    // transport of 768-byte frames that is not wired into any connection.
    log::info!("Key exchange: ML-KEM-1024 (ML-KEM-768 as the fallback); host and user keys: Falcon-512");
    log::info!("Transport: AES-256-GCM frames, each as long as its message (frame sizes are visible)");
    if args.quantum_native {
        log::warn!("--quantum-native has no effect: the fixed-size frame transport is not connected to the server");
    }
    let _ = quantum_native;
    log::info!("QKD: not used (sessions are post-quantum only)");

    // Start server
    match server.start().await {
        Ok(()) => {
            log::info!("Server stopped normally");
        }
        Err(e) => {
            eprintln!("Server error: {}", e);
            process::exit(1);
        }
    }

    // Clean up PID file on normal exit
    if args.daemon {
        let _ = std::fs::remove_file(&args.pid_file);
    }
}

/// Load QKD configuration from file
///
/// Supports JSON format. Example config file:
/// ```json
/// {
///     "endpoint": "https://192.168.0.4/api/v1/keys",
///     "cert_path": "/etc/qssh/qkd-cert.pem",
///     "key_path": "/etc/qssh/qkd-key.pem",
///     "ca_path": "/etc/qssh/qkd-ca.pem",
///     "timeout_ms": 5000
/// }
/// ```
async fn load_qkd_config(path: &PathBuf) -> Result<QkdFileConfig, Box<dyn std::error::Error>> {
    let contents = fs::read_to_string(path).await?;

    let config: QkdFileConfig = serde_json::from_str(&contents)?;

    log::debug!("QKD config: endpoint={:?}, cert={:?}, key={:?}, ca={:?}",
        config.endpoint, config.cert_path, config.key_path, config.ca_path);

    Ok(config)
}

/// Generate host keys and save to file
async fn generate_host_keys(path: &PathBuf, listen: &str) -> Result<(), Box<dyn std::error::Error>> {
    use qssh::crypto::PqKeyExchange;

    // Create directory if needed
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).await?;
    }

    // Generate keys
    let host_key = PqKeyExchange::new()?;
    let key_bytes = host_key.to_bytes();

    // Created 0600 from the start: the file holds the private host key.
    // Never replaced: clients pin this key, so a new one locks them all out.
    {
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
        {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                return Err(format!(
                    "{} already exists; it is this server's identity and clients have pinned it. \
                     Remove it first if you really mean to replace it.",
                    path.display()
                )
                .into());
            }
            Err(e) => return Err(e.into()),
        };
        file.write_all(&key_bytes)?;
        std::fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
    }

    // The public half clients pin: the Falcon-512 key that signs handshakes.
    let pk_path = path.with_extension("pub");
    let public_b64 = base64::engine::general_purpose::STANDARD.encode(&host_key.falcon_pk);
    let fingerprint = qssh::known_hosts::KnownHosts::generate_fingerprint(&host_key.falcon_pk);
    let host = hostname::get()
        .ok()
        .and_then(|h| h.into_string().ok())
        .unwrap_or_else(|| "qsshd".to_string());
    fs::write(&pk_path, format!("qssh-falcon512 {} host@{}\n", public_b64, host).as_bytes()).await?;
    println!("Host key fingerprint (Falcon-512): {}", fingerprint);
    println!("Public key saved to: {:?}", pk_path);
    println!("Clients show this fingerprint on first connection; compare it before accepting.");
    let port = listen.rsplit_once(':').map(|(_, p)| p).unwrap_or("22222");
    println!("To provision a client in advance, add this line to its ~/.qssh/known_hosts");
    println!("(use the name and port clients dial; {} is the --listen port):", port);
    println!("[{}]:{} falcon512 {}", host, port, public_b64);

    Ok(())
}

/// Load host key from file
async fn load_host_key(path: &PathBuf) -> Result<qssh::crypto::PqKeyExchange, Box<dyn std::error::Error>> {
    let data = fs::read(path).await?;
    let key = qssh::crypto::PqKeyExchange::from_bytes(&data)?;
    Ok(key)
}

/// Load authorized keys file
async fn load_authorized_keys(path: &PathBuf) -> Result<Vec<(String, Vec<u8>)>, Box<dyn std::error::Error>> {
    let contents = fs::read_to_string(path).await?;
    let mut keys = Vec::new();
    
    for line in contents.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        
        // Support two formats:
        // 1. Standard SSH format: algorithm public-key [comment]
        // 2. QSSH format: username algorithm public-key
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 2 {
            if parts[0].starts_with("qssh-") {
                // Standard SSH format: qssh-algorithm key [comment]
                let algorithm = parts[0];
                let pubkey_b64 = parts[1];
                let comment = if parts.len() > 2 {
                    parts[2..].join(" ")
                } else {
                    String::new()
                };
                
                // Extract username from comment (format: user@host)
                let username = comment.split('@').next().unwrap_or("*");
                
                // Decode base64 public key
                if let Ok(pubkey) = base64::engine::general_purpose::STANDARD.decode(pubkey_b64) {
                    keys.push((username.to_string(), pubkey));
                    log::info!("Loaded key for user '{}' ({})", username, algorithm);
                } else {
                    log::warn!("Invalid public key for {}", algorithm);
                }
            } else if parts.len() >= 3 {
                // QSSH format: username algorithm public-key
                let username = parts[0];
                let _algorithm = parts[1];
                let pubkey_b64 = parts[2];
                
                if let Ok(pubkey) = base64::engine::general_purpose::STANDARD.decode(pubkey_b64) {
                    keys.push((username.to_string(), pubkey));
                    log::info!("Loaded key for user '{}'", username);
                } else {
                    log::warn!("Invalid public key for user {}", username);
                }
            }
        }
    }
    
    Ok(keys)
}

// Example authorized_keys file format:
// ```
// # QSSH Authorized Keys
// # Format: username algorithm base64-encoded-public-key
// alice sphincs+ MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCg...
// bob falcon512 MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCg...
// ```