//! QSSH Client - Quantum-secure SSH replacement

use clap::Parser;
use qssh::{QsshConfig, PqAlgorithm, QsshClient, ReconnectConfig, HostKeyChecking, security_tiers::SecurityTier};
use qssh::config::ConfigParser;
use qssh::port_forward::PortForwardManager;
use qssh::multiplex::{ControlMaster, ControlClient};
use qssh::proxy::{ProxyConnection, ProxyConfig, ProxyType};
use log::info;
use std::process;
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Parser, Debug)]
#[clap(name = "qssh")]
#[clap(about = "Quantum-Secure Shell - Connect to remote systems with post-quantum security")]
#[clap(version = env!("CARGO_PKG_VERSION"))]
struct Args {
    /// User@host to connect to
    destination: String,

    /// A command to run there, as with ssh: `qssh host command arguments`.
    /// The words are joined with spaces and handed to the account's shell.
    /// (`-c 'command'` says the same.) This is the form the tools made for
    /// ssh use: `GIT_SSH_COMMAND=qssh git ...`, `rsync -e qssh ...`.
    #[clap(trailing_var_arg = true, value_name = "COMMAND")]
    command_words: Vec<String>,

    /// Login name, as ssh's -l. A name before `@` in the destination wins.
    #[clap(short = 'l', value_name = "NAME")]
    login: Option<String>,

    /// A setting in the form ssh takes, `-o Name=value`. Understood: Port,
    /// User, HostName, StrictHostKeyChecking (`no` is taken as accept-new:
    /// a host key that changed is still refused), UserKnownHostsFile and
    /// BatchMode (never ask anything). Any other is accepted and has no
    /// effect, so that tools made for ssh can call qssh.
    #[clap(short = 'o', value_name = "NAME=VALUE")]
    options: Vec<String>,

    /// The command gets no input, as ssh's -n
    #[clap(short = 'n')]
    no_input: bool,

    /// Say less: errors only, as ssh's -q
    #[clap(short = 'q')]
    quiet: bool,

    /// Print the host, account and port this command line leads to, and
    /// leave without connecting, as ssh's -G
    #[clap(short = 'G')]
    print_settings: bool,

    /// As ssh's -t. A command given here still runs without a terminal.
    #[clap(short = 't', action = clap::ArgAction::Count)]
    want_terminal: u8,

    /// As ssh's -T: no terminal for a command (it never has one)
    #[clap(short = 'T')]
    no_terminal: bool,

    /// As ssh's -x: no X11 forwarding (there is none)
    #[clap(short = 'x', hide = true)]
    no_x11: bool,

    /// As ssh's -a: no agent forwarding (none unless -A)
    #[clap(short = 'a', hide = true)]
    no_agent: bool,
    
    /// Port to connect to. Given here, it wins over a `Port` of
    /// ~/.qssh/config; left out, the config's port is used, else 22222
    #[clap(short = 'p', long)]
    port: Option<u16>,
    
    /// No effect yet: qssh does not use keys from a QKD key service (the
    /// server's half of that exchange does not exist). The session is
    /// post-quantum only. Kept so that old command lines still run.
    #[clap(long)]
    qkd: bool,
    
    /// No effect (see --qkd)
    #[clap(long)]
    qkd_endpoint: Option<String>,
    
    /// No effect (see --qkd)
    #[clap(long)]
    qkd_cert: Option<String>,
    
    /// No effect (see --qkd)
    #[clap(long)]
    qkd_key: Option<String>,
    
    /// No effect (see --qkd)
    #[clap(long)]
    qkd_ca: Option<String>,
    
    /// Local port forwarding (e.g., 8080:localhost:80)
    #[clap(short = 'L', long)]
    local: Vec<String>,
    
    /// Remote port forwarding (e.g., 9000:localhost:9000)
    #[clap(short = 'R', long)]
    remote: Vec<String>,

    /// Dynamic port forwarding / SOCKS5 proxy (e.g., 1080)
    #[clap(short = 'D', long)]
    dynamic: Vec<String>,
    
    /// No effect, kept so that old command lines still run: host and
    /// user keys are Falcon-512
    #[clap(long, default_value = "sphincs")]
    pq_algo: String,
    
    /// Execute command instead of shell (the same as giving it after the
    /// destination)
    #[clap(short = 'c', long)]
    command: Option<String>,

    /// No shell and no command: only the forwards (-L, -R, -D), kept up
    /// until the connection ends or Ctrl-C
    #[clap(short = 'N', long = "no-command", conflicts_with = "command")]
    forward_only: bool,

    /// Use password authentication
    #[clap(short = 'P', long)]
    use_password: bool,

    /// No effect yet: X11 forwarding is not available in this version. The
    /// session runs without it.
    #[clap(short = 'X', long)]
    x11: bool,

    /// No effect yet (see -X)
    #[clap(short = 'Y', long)]
    trusted_x11: bool,

    /// Enable agent forwarding (forwards QSSH_AUTH_SOCK to remote)
    #[clap(short = 'A', long = "agent-forward")]
    agent_forward: bool,

    /// Verbose output
    #[clap(short, long)]
    verbose: bool,

    /// No effect, kept so that old command lines still run: the transport
    /// of fixed-size frames is not connected to any connection
    #[clap(long)]
    quantum_native: bool,

    /// No effect, kept so that old command lines still run
    #[clap(long)]
    classical: bool,

    /// Auto-reconnect on disconnect (exponential backoff)
    #[clap(long)]
    persistent: bool,

    /// Maximum reconnection attempts (0 = infinite, default 10)
    #[clap(long, default_value = "10")]
    max_retries: u32,

    /// Control socket path for connection multiplexing (like ssh -S)
    /// If a master is already running, new sessions reuse its connection.
    /// Otherwise, this process becomes the master.
    #[clap(short = 'S', long = "ctl-path")]
    ctl_path: Option<String>,

    /// ProxyJump through intermediate host (e.g., user@jumphost or user@jump1,jump2)
    #[clap(short = 'J', long = "proxy-jump")]
    jump: Option<String>,

    /// What to do when the server's host key is not in known_hosts yet:
    /// `yes` refuses, `ask` asks on the terminal (the default), `accept-new`
    /// pins it. A host key that differs from the pinned one is always refused.
    #[clap(long = "strict-host-key-checking", value_name = "yes|ask|accept-new")]
    strict_host_key_checking: Option<String>,

    /// known_hosts file (default: ~/.qssh/known_hosts)
    #[clap(long = "known-hosts", value_name = "PATH")]
    known_hosts: Option<PathBuf>,
}

#[tokio::main]
async fn main() {
    let mut args = Args::parse();

    // `qssh host command arguments`, as with ssh: the same as -c.
    if !args.command_words.is_empty() {
        if args.command.is_some() {
            eprintln!("Error: a command was given twice: with -c and after the destination");
            process::exit(2);
        }
        if args.forward_only {
            eprintln!("Error: -N is for no command, and a command was given");
            process::exit(2);
        }
        args.command = Some(args.command_words.join(" "));
    }
    let args = args;
    let settings = SshStyleSettings::parse(&args.options).unwrap_or_else(|e| {
        eprintln!("Error: -o {}", e);
        process::exit(2);
    });

    // Initialize logging
    if args.quiet && !args.verbose {
        env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("error"))
            .target(env_logger::Target::Stderr)
            .init();
    } else if args.verbose {
        env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("debug"))
            .target(env_logger::Target::Stderr)
            .init();
    } else {
        env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("warn"))
            .target(env_logger::Target::Stderr)
            .init();
    }
    
    // Load config file
    let config_parser = ConfigParser::load_default().unwrap_or_else(|e| {
        if args.verbose {
            eprintln!("Warning: Failed to load config file: {}", e);
        }
        ConfigParser::parse("").unwrap()
    });

    // Parse destination
    let (username, hostname) = if args.destination.contains('@') {
        let parts: Vec<&str> = args.destination.split('@').collect();
        if parts.len() != 2 {
            eprintln!("Error: Invalid destination format. Use user@host or host");
            process::exit(1);
        }
        (Some(parts[0].to_string()), parts[1].to_string())
    } else {
        (None, args.destination.clone())
    };

    // Get config for host
    let host_config = config_parser.get_host_config(&hostname);

    // The account: before `@`, then -l, then -o User, then the settings file.
    let username = username
        .or(args.login.clone())
        .or(settings.user.clone())
        .or(host_config.user)
        .unwrap_or_else(|| {
            eprintln!("Error: Username not specified. Use user@host or configure in ~/.qssh/config");
            process::exit(1);
        });

    let port = choose_port(args.port.or(settings.port), host_config.port);

    let reached = settings.hostname.clone().or(host_config.hostname).unwrap_or_else(|| hostname.clone());
    let host = format!("{}:{}", reached, port);

    if args.print_settings {
        // What tools made for ssh ask before they use it (git does, to
        // learn whether the program takes ssh's options).
        println!("user {}\nhostname {}\nport {}", username, reached, port);
        return;
    }
    
    // Parse local forward specs (-L)
    let mut local_forwards = Vec::new();
    for spec in &args.local {
        match PortForwardManager::parse_forward_spec(spec, "local") {
            Ok(fwd) => local_forwards.push(fwd),
            Err(e) => {
                eprintln!("Error: Invalid local forward spec '{}': {}", spec, e);
                process::exit(1);
            }
        }
    }
    
    // Determine PQ algorithm (Kyber removed due to vulnerabilities)
    let pq_algorithm = match args.pq_algo.as_str() {
        "sphincs" => PqAlgorithm::SphincsPlus,
        "falcon" | "falcon512" => PqAlgorithm::Falcon512,
        "falcon1024" => PqAlgorithm::Falcon1024,
        _ => {
            eprintln!("Error: Unknown PQ algorithm: {}", args.pq_algo);
            eprintln!("Available algorithms: sphincs, falcon512, falcon1024");
            process::exit(1);
        }
    };
    
    // Handle password authentication
    let password = if args.use_password && settings.batch_mode {
        eprintln!("Error: -P asks for a password, and BatchMode says to ask nothing");
        process::exit(2);
    } else if args.use_password {
        // Prompt for password
        eprint!("Password: ");
        rpassword::read_password().ok()
    } else {
        None
    };

    // Determine transport type
    let quantum_native = !args.classical;

    // Host key policy: command line, then config file, then ask.
    let strict_host_key_checking = match args.strict_host_key_checking.as_deref() {
        Some(value) => HostKeyChecking::parse(value).unwrap_or_else(|| {
            eprintln!("Error: --strict-host-key-checking takes yes, ask or accept-new");
            process::exit(1);
        }),
        None => settings
            .strict_host_key_checking
            .or(host_config.strict_host_key_checking)
            .unwrap_or(HostKeyChecking::Ask),
    };
    // Told to ask nothing: a host key that is not known yet is refused
    // instead of being asked about.
    let strict_host_key_checking = match strict_host_key_checking {
        HostKeyChecking::Ask if settings.batch_mode => HostKeyChecking::Strict,
        other => other,
    };
    let known_hosts_file = args
        .known_hosts
        .clone()
        .or(settings.known_hosts.clone())
        .or(host_config.user_known_hosts_file.clone());

    // Create configuration
    let config = QsshConfig {
        server: host.clone(),
        username: username.clone(),
        password,
        port_forwards: Vec::new(), // -L forwards handled via PortForwardManager below
        use_qkd: args.qkd,
        qkd_endpoint: args.qkd_endpoint.clone(),
        qkd_cert_path: args.qkd_cert.clone(),
        qkd_key_path: args.qkd_key.clone(),
        qkd_ca_path: args.qkd_ca.clone(),
        pq_algorithm,
        kex_algorithm: host_config.kex_algorithm.unwrap_or_default(),
        key_rotation_interval: 3600, // 1 hour
        security_tier: SecurityTier::default(),
        quantum_native,
        strict_host_key_checking,
        known_hosts_file,
    };
    
    info!("Connecting to {} as {}...", host, username);
    // What the connection really uses (src/handshake.rs): the options
    // below never changed it. Until 0.6.0 this printed the --pq-algo value
    // (SPHINCS+ by default) and a transport of 768-byte frames, neither of
    // which any connection uses.
    info!("Key exchange: ML-KEM-1024 (ML-KEM-768 as the fallback); host and user keys: Falcon-512");
    info!("Transport: AES-256-GCM frames, each as long as its message");
    if args.pq_algo != "sphincs" {
        eprintln!("Warning: --pq-algo has no effect: keys are Falcon-512, whatever it says");
    }
    if args.quantum_native {
        eprintln!("Warning: --quantum-native has no effect: the fixed-size frame transport is not connected to the client");
    }
    
    if args.qkd || args.qkd_endpoint.is_some() || args.qkd_cert.is_some() || args.qkd_key.is_some() || args.qkd_ca.is_some() {
        eprintln!(
            "Warning: --qkd has no effect: qssh does not use keys from a QKD key service yet. \
             This session is post-quantum only."
        );
    }
    
    // Parse remote forward specs
    let mut remote_forwards = Vec::new();
    for spec in &args.remote {
        match PortForwardManager::parse_forward_spec(spec, "remote") {
            Ok(fwd) => remote_forwards.push(fwd),
            Err(e) => {
                eprintln!("Error: Invalid remote forward spec '{}': {}", spec, e);
                process::exit(1);
            }
        }
    }

    // Parse dynamic forward specs (-D SOCKS5)
    let mut dynamic_forwards = Vec::new();
    for spec in &args.dynamic {
        match PortForwardManager::parse_forward_spec(spec, "dynamic") {
            Ok(fwd) => dynamic_forwards.push(fwd),
            Err(e) => {
                eprintln!("Error: Invalid dynamic forward spec '{}': {}", spec, e);
                process::exit(1);
            }
        }
    }

    let has_remote_forwards = !remote_forwards.is_empty();
    let has_forwards = !local_forwards.is_empty() || !remote_forwards.is_empty() || !dynamic_forwards.is_empty();
    if args.forward_only && !has_forwards {
        eprintln!("Error: -N keeps forwards up and none was given (-L, -R or -D)");
        process::exit(1);
    }

    // ──── Multiplexing: -S <socket_path> ────
    // If a control master is already running, connect as a client (reuse existing PQ tunnel).
    // Otherwise fall through to normal connect and optionally become the master.
    if let Some(ref ctl_path_str) = args.ctl_path {
        let ctl_path = expand_tilde(ctl_path_str);
        if ControlMaster::check_master(&ctl_path).await {
            info!("Reusing existing connection via control master at {:?}", ctl_path);

            let mut mux_client = ControlClient::new(ctl_path);
            match mux_client.connect().await {
                Ok(()) => {
                    match mux_client.new_session(args.command.clone()).await {
                        Ok(session_id) => {
                            info!("Multiplexed session {} created", session_id);
                            // For exec mode: read output from session
                            // For shell mode: the session runs in the master, we just wait
                            eprintln!("Session {} active on existing connection. Press Ctrl+C to close.", session_id);
                            tokio::signal::ctrl_c().await.ok();
                            let _ = mux_client.close_session(session_id).await;
                        }
                        Err(e) => {
                            eprintln!("Failed to create multiplexed session: {}", e);
                            process::exit(1);
                        }
                    }
                }
                Err(e) => {
                    eprintln!("Failed to connect to control master: {}", e);
                    process::exit(1);
                }
            }
            return;
        }
    }

    // Build reconnect config
    let reconnect_config = if args.persistent {
        Some(ReconnectConfig {
            max_attempts: args.max_retries,
            ..ReconnectConfig::default()
        })
    } else {
        None
    };

    // Outer reconnect loop — re-entered when --persistent and the session drops
    let mut session_count = 0u32;
    loop {
        session_count += 1;

        // Create client and connect
        let mut client = QsshClient::new(config.clone());

        let connect_result = if let Some(ref jump_spec) = args.jump {
            // ProxyJump: connect through intermediate host
            info!("Using ProxyJump through: {}", jump_spec);
            let proxy_config = ProxyConfig {
                proxy_type: ProxyType::Jump,
                target: jump_spec.clone(),
                options: Vec::new(),
            };
            let proxy = ProxyConnection::new(proxy_config, config.clone());

            // Extract host and port from the server address
            let parts: Vec<&str> = config.server.split(':').collect();
            let proxy_host = parts[0];
            let proxy_port: u16 = parts.get(1).and_then(|p| p.parse().ok()).unwrap_or(22222);

            match proxy.connect(proxy_host, proxy_port).await {
                Ok(stream) => client.connect_via_stream(stream).await,
                Err(e) => Err(e),
            }
        } else if let Some(ref rc) = reconnect_config {
            client.connect_with_retry(rc).await
        } else {
            client.connect().await
        };

        match connect_result {
            Ok(()) => {
                if session_count > 1 {
                    eprintln!("Reconnected (session #{})", session_count);
                }
                info!("Connected successfully!");

                // Start control master if -S was requested and no master existed
                if let Some(ref ctl_path_str) = args.ctl_path {
                    if let Some(transport) = client.transport() {
                        let ctl_path = expand_tilde(ctl_path_str);
                        let master = ControlMaster::new(ctl_path.clone(), Arc::new(transport.clone()));
                        info!("Starting control master at {:?}", ctl_path);
                        tokio::spawn(async move {
                            if let Err(e) = master.start().await {
                                log::error!("Control master error: {}", e);
                            }
                        });
                    }
                }

                // Set up port forwards (-L and -R) via PortForwardManager
                if has_forwards {
                    if let Some(transport) = client.transport() {
                        let transport = Arc::new(transport.clone());
                        let mut pfm = PortForwardManager::new(transport);
                        for fwd in &local_forwards {
                            pfm.add_forward(fwd.clone());
                        }
                        for fwd in &remote_forwards {
                            pfm.add_forward(fwd.clone());
                        }
                        for fwd in &dynamic_forwards {
                            pfm.add_forward(fwd.clone());
                        }
                        match pfm.start_all().await {
                            Ok(()) => {
                                info!("Port forwards established");
                                client.set_remote_forward_state(
                                    pfm.remote_registry(),
                                    pfm.channel_router(),
                                );
                            }
                            Err(e) => {
                                eprintln!("Error setting up port forwards: {}", e);
                                if reconnect_config.is_none() { process::exit(1); }
                            }
                        }
                    }
                }

                // Enable X11 forwarding if requested
                if args.x11 || args.trusted_x11 {
                    eprintln!(
                        "Warning: X11 forwarding is not available in this version of qssh: \
                         the session runs without it"
                    );
                }

                // Enable agent forwarding if requested
                if args.agent_forward {
                    match client.enable_agent_forwarding().await {
                        Ok(()) => info!("Agent forwarding enabled"),
                        Err(e) => eprintln!("Warning: Failed to enable agent forwarding: {}", e),
                    }
                }

                // Only the forwards, a command, or a shell
                if args.forward_only {
                    info!("Forwards are up; Ctrl-C ends them");
                    tokio::select! {
                        ended = client.run_forward_loop() => {
                            if let Err(e) = ended {
                                log::debug!("Forward loop ended: {}", e);
                            }
                            eprintln!("qssh: the connection ended");
                        }
                        _ = tokio::signal::ctrl_c() => {}
                    }
                    if reconnect_config.is_none() {
                        let _ = client.disconnect().await;
                        process::exit(0);
                    }
                } else if let Some(ref command) = args.command {
                    // The command gets this program's input, and its two
                    // outputs go to this program's two outputs, as bytes
                    // and as they come.
                    //
                    // Our own input and outputs are read and written
                    // patiently (see `qssh::stdio`): a program that calls
                    // qssh as it would ssh may hand them over in
                    // non-blocking mode, as rsync does.
                    use tokio::io::AsyncWriteExt;
                    let (mut stdout, stdout_carried) = qssh::stdio::output(1);
                    let (mut stderr, stderr_carried) = qssh::stdio::output(2);
                    if args.want_terminal > 0 && !args.quiet {
                        eprintln!("Warning: -t has no effect on a command: it runs without a terminal");
                    }
                    // With -n our input is not even read.
                    let mut stdin = if args.no_input { None } else { Some(qssh::stdio::input(0)) };
                    let input = stdin.as_mut().map(|s| s as &mut (dyn tokio::io::AsyncRead + Unpin + Send));
                    let ran = client.exec_stream(command, input, &mut stdout, &mut stderr).await;
                    // What the command printed has all reached our outputs
                    // before anything else is said or we leave.
                    let _ = stdout.shutdown().await;
                    let _ = stderr.shutdown().await;
                    drop((stdout, stderr));
                    let _ = stdout_carried.await;
                    let _ = stderr_carried.await;
                    match ran {
                        Ok(exit_code) => {
                            if reconnect_config.is_none() {
                                // The command has ended. As with OpenSSH,
                                // forwards asked for with it are served
                                // only as long as one of them still carries
                                // a connection: `-N` is the way to keep
                                // forwards up. (Until 0.7.0 the program
                                // stayed until Ctrl-C whenever a forward
                                // had been asked for, in the settings file
                                // too: a scripted command never returned.)
                                if has_remote_forwards || has_forwards {
                                    let _ = client.serve_forwards_while_in_use().await;
                                }
                                // Leave with the command's own status. Said
                                // here and not by falling out of main: a read
                                // of the terminal may still be pending, and
                                // it would keep the runtime from ending.
                                let _ = client.disconnect().await;
                                process::exit(exit_code as i32);
                            }
                        }
                        Err(e) => {
                            eprintln!("Command execution failed: {}", e);
                            if reconnect_config.is_none() { process::exit(255); }
                        }
                    }

                    // If forwards are active, keep connection alive
                    if has_remote_forwards || has_forwards {
                        info!("Exec completed, keeping connection alive for port forwards");
                        info!("Press Ctrl+C to disconnect");
                        if let Err(e) = client.run_forward_loop().await {
                            log::debug!("Forward loop ended: {}", e);
                        }
                    }
                } else {
                    // Interactive shell
                    match client.shell_with_status().await {
                        Ok(status) => {
                            info!("Shell session terminated normally");
                            if reconnect_config.is_none() {
                                // Leave with the shell's own status, and say
                                // so here: a read of the keyboard is still
                                // pending and would keep the runtime from
                                // ending until a key is pressed.
                                let _ = client.disconnect().await;
                                if let Some(ref ctl_path_str) = args.ctl_path {
                                    let _ = std::fs::remove_file(expand_tilde(ctl_path_str));
                                }
                                process::exit(status as i32);
                            }
                        }
                        Err(e) => {
                            eprintln!("Shell error: {}", e);
                            eprintln!("Error details: {:?}", e);
                        }
                    }
                }

                // Disconnect
                let _ = client.disconnect().await;

                // Clean up control master socket on disconnect
                if let Some(ref ctl_path_str) = args.ctl_path {
                    let ctl_path = expand_tilde(ctl_path_str);
                    let _ = std::fs::remove_file(&ctl_path);
                }
            }
            Err(e) => {
                eprintln!("Connection failed: {}", e);
                if reconnect_config.is_none() { process::exit(1); }
                // --persistent: the connect_with_retry already exhausted retries
                process::exit(1);
            }
        }

        // If not persistent, exit after one session
        if reconnect_config.is_none() {
            break;
        }

        // Persistent mode: brief pause then reconnect
        eprintln!("Session ended. Reconnecting in 1s...");
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
}

fn expand_tilde(path: &str) -> PathBuf {
    if path.starts_with("~/") {
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(format!("{}{}", home, &path[1..]));
        }
    }
    PathBuf::from(path)
}

/// The port to dial: the command line's when one was given, else the
/// configuration's, else 22222.
///
/// Until 0.6.0 the option had 22222 as its default value and was honoured
/// only when it differed from it, so `-p 22222` could not be told from no
/// option at all, and a `Port` in ~/.qssh/config won over it.
fn choose_port(command_line: Option<u16>, config: Option<u16>) -> u16 {
    command_line.or(config).unwrap_or(22222)
}

#[cfg(test)]
mod port_tests {
    use super::choose_port;

    #[test]
    fn a_port_given_on_the_command_line_wins_even_when_it_is_the_default() {
        assert_eq!(choose_port(Some(22222), Some(4242)), 22222);
        assert_eq!(choose_port(Some(2200), Some(4242)), 2200);
        assert_eq!(choose_port(None, Some(4242)), 4242);
        assert_eq!(choose_port(Some(22222), None), 22222);
        assert_eq!(choose_port(None, None), 22222);
    }
}

/// The settings given as ssh gives them, `-o Name=value` (or `-o "Name value"`).
#[derive(Debug, Default, PartialEq)]
struct SshStyleSettings {
    port: Option<u16>,
    user: Option<String>,
    hostname: Option<String>,
    strict_host_key_checking: Option<HostKeyChecking>,
    known_hosts: Option<PathBuf>,
    batch_mode: bool,
}

impl SshStyleSettings {
    /// Read the settings qssh understands. The first of a name wins, as
    /// with ssh. A setting qssh does not have is accepted and does
    /// nothing; one it has with a value it cannot read is an error.
    fn parse(options: &[String]) -> Result<Self, String> {
        let mut settings = Self::default();
        let mut seen = std::collections::HashSet::new();
        for option in options {
            let option = option.trim();
            let (name, value) = match option.split_once('=') {
                Some((name, value)) => (name.trim(), value.trim()),
                None => match option.split_once(char::is_whitespace) {
                    Some((name, value)) => (name.trim(), value.trim()),
                    None => return Err(format!("{option:?}: expected Name=value")),
                },
            };
            let name = name.to_ascii_lowercase();
            if !seen.insert(name.clone()) {
                continue;
            }
            let yes_or_no = |value: &str| match value.to_ascii_lowercase().as_str() {
                "yes" | "true" => Ok(true),
                "no" | "false" => Ok(false),
                _ => Err(format!("{option:?}: expected yes or no")),
            };
            match name.as_str() {
                "port" => {
                    settings.port = Some(value.parse().map_err(|_| format!("{option:?}: not a port"))?);
                }
                "user" => settings.user = Some(value.to_string()),
                "hostname" => settings.hostname = Some(value.to_string()),
                "stricthostkeychecking" => {
                    settings.strict_host_key_checking = Some(
                        HostKeyChecking::parse(value)
                            .ok_or_else(|| format!("{option:?}: expected yes, no, ask or accept-new"))?,
                    );
                }
                "userknownhostsfile" => settings.known_hosts = Some(expand_tilde(value)),
                "batchmode" => settings.batch_mode = yes_or_no(value)?,
                other => log::debug!("-o {}: qssh has no such setting; no effect", other),
            }
        }
        Ok(settings)
    }
}

#[cfg(test)]
mod ssh_style_tests {
    use super::*;
    use clap::Parser;

    fn parse(line: &[&str]) -> Args {
        Args::try_parse_from(line).unwrap_or_else(|e| panic!("{line:?} was refused: {e}"))
    }

    #[test]
    fn a_command_after_the_destination_is_taken_whole() {
        // What rsync runs: every word after the host is the command, the
        // ones that look like options too.
        let args = parse(&["qssh", "-l", "me", "host", "rsync", "--server", "-vlogDtpre.iLsfxC", ".", "dest/"]);
        assert_eq!(args.destination, "host");
        assert_eq!(args.login.as_deref(), Some("me"));
        assert_eq!(args.command_words, ["rsync", "--server", "-vlogDtpre.iLsfxC", ".", "dest/"]);
        assert_eq!(args.command, None);
        // What git runs.
        let args = parse(&["qssh", "-o", "SendEnv=GIT_PROTOCOL", "-p", "2200", "git@host", "git-upload-pack 'a/b.git'"]);
        assert_eq!((args.port, args.destination.as_str()), (Some(2200), "git@host"));
        assert_eq!(args.command_words, ["git-upload-pack 'a/b.git'"]);
    }

    #[test]
    fn options_after_the_destination_are_still_options() {
        // The form qssh always had.
        let args = parse(&["qssh", "me@host", "-c", "echo ok"]);
        assert_eq!(args.command.as_deref(), Some("echo ok"));
        assert!(args.command_words.is_empty());
        let args = parse(&["qssh", "me@host", "-N", "-L", "8080:127.0.0.1:80"]);
        assert!(args.forward_only && args.command_words.is_empty());
        assert_eq!(args.local, ["8080:127.0.0.1:80"]);
    }

    #[test]
    fn the_flags_tools_made_for_ssh_pass_are_taken() {
        let args = parse(&["qssh", "-x", "-a", "-T", "-q", "-n", "-oBatchMode=yes", "host", "true"]);
        assert!(args.quiet && args.no_input && args.no_terminal);
        assert_eq!(args.options, ["BatchMode=yes"]);
        assert_eq!(parse(&["qssh", "-tt", "host", "true"]).want_terminal, 2);
        assert!(parse(&["qssh", "-G", "host"]).print_settings);
        // A key file named on the command line is not something qssh can
        // honour: refused, not ignored.
        assert!(Args::try_parse_from(["qssh", "-i", "key", "host", "true"]).is_err());
    }

    #[test]
    fn settings_in_ssh_form_are_read() {
        let given: Vec<String> = [
            "Port=2200",
            "user alice",
            "HostName=10.0.0.9",
            "StrictHostKeyChecking=no",
            "UserKnownHostsFile=/tmp/known",
            "BatchMode=yes",
            "SendEnv=GIT_PROTOCOL",
            "ServerAliveInterval 30",
            "Port=1",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let settings = SshStyleSettings::parse(&given).unwrap();
        assert_eq!(settings.port, Some(2200), "the first of a name wins");
        assert_eq!(settings.user.as_deref(), Some("alice"));
        assert_eq!(settings.hostname.as_deref(), Some("10.0.0.9"));
        // "no" never means "accept a host key that changed".
        assert_eq!(settings.strict_host_key_checking, Some(HostKeyChecking::AcceptNew));
        assert_eq!(settings.known_hosts, Some(PathBuf::from("/tmp/known")));
        assert!(settings.batch_mode);

        for bad in ["Port=many", "BatchMode=perhaps", "StrictHostKeyChecking=sometimes", "JustAName"] {
            assert!(SshStyleSettings::parse(&[bad.to_string()]).is_err(), "{bad} was accepted");
        }
    }
}
