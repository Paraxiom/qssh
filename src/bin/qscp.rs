//! qscp: copy files to and from a qssh server.
//!
//! The copy runs over the command path (src/copy.rs), as the account, so it
//! works for every account a login works for. Until 0.6.0 it used the SFTP
//! subsystem, which a root qsshd refuses to every account but root.

use clap::Parser;
use qssh::config::ConfigParser;
use qssh::copy::{self, Copied};
use qssh::{security_tiers::SecurityTier, HostKeyChecking, PqAlgorithm, QsshClient, QsshConfig};
use std::path::{Path, PathBuf};

#[derive(Parser, Debug)]
#[clap(name = "qscp")]
#[clap(about = "Copy files to and from a qssh server: qscp [-r] [-p] SOURCE... DESTINATION, one side being [user@]host:path")]
#[clap(version = env!("CARGO_PKG_VERSION"))]
struct Args {
    /// The sources, then the destination. Exactly one side is on a server,
    /// written [user@]host:path (an empty path is the home directory)
    #[clap(required = true, num_args = 2.., value_name = "PATH")]
    paths: Vec<String>,

    /// Port to connect to (default: the Port of ~/.qssh/config, else 22222)
    #[clap(short = 'P', long)]
    port: Option<u16>,

    /// Copy directories with everything in them (links are not followed)
    #[clap(short, long)]
    recursive: bool,

    /// Give the copies the permissions and modification times of the files
    #[clap(short, long)]
    preserve: bool,

    /// Verbose output
    #[clap(short, long)]
    verbose: bool,

    /// Say what was copied
    #[clap(long)]
    progress: bool,

    /// No effect, kept so that old command lines still run
    #[clap(long, hide = true)]
    qkd: bool,

    /// What to do when the server's host key is not in known_hosts yet:
    /// `yes` refuses, `ask` asks on the terminal (the default), `accept-new`
    /// pins it. A host key that differs from the pinned one is always refused.
    #[clap(long = "strict-host-key-checking", value_name = "yes|ask|accept-new")]
    strict_host_key_checking: Option<String>,

    /// known_hosts file (default: ~/.qssh/known_hosts)
    #[clap(long = "known-hosts", value_name = "PATH")]
    known_hosts: Option<PathBuf>,
}

type Failure = Box<dyn std::error::Error>;

#[tokio::main]
async fn main() {
    let args = Args::parse();
    let level = if args.verbose { "debug" } else { "warn" };
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or(level))
        .target(env_logger::Target::Stderr)
        .init();

    match run(&args).await {
        Ok(copied) => {
            for line in &copied.skipped {
                eprintln!("qscp: left out: {line}");
            }
            if args.progress || args.verbose {
                eprintln!("qscp: {} file(s), {} bytes", copied.files, copied.bytes);
            }
        }
        Err(e) => {
            eprintln!("qscp: {e}");
            std::process::exit(1);
        }
    }
}

async fn run(args: &Args) -> Result<Copied, Failure> {
    let (sources, destination) = args.paths.split_at(args.paths.len() - 1);
    let destination = &destination[0];
    let remote_sources: Vec<_> = sources.iter().map(|s| copy::parse_remote_spec(s)).collect();

    match copy::parse_remote_spec(destination) {
        Some((user, host, path)) => {
            if remote_sources.iter().any(|s| s.is_some()) {
                return Err("both sides are on a server: one side must be local".into());
            }
            let mut client = connect(args, user, &host).await?;
            let result = upload(args, &client, sources, &path).await;
            let _ = client.disconnect().await;
            result
        }
        None => {
            if remote_sources.iter().any(|s| s.is_none()) {
                return Err("neither side is on a server: write one as [user@]host:path \
                            (a local name with a colon before any slash is written ./name)"
                    .into());
            }
            let local = Path::new(destination);
            if sources.len() > 1 && !local.is_dir() {
                return Err(format!("{destination} must be a directory to receive several sources").into());
            }
            let mut total = Copied::default();
            for (user, host, path) in remote_sources.into_iter().flatten() {
                let mut client = connect(args, user, &host).await?;
                let result = download(args, &client, &path, local).await;
                let _ = client.disconnect().await;
                add(&mut total, result?);
            }
            Ok(total)
        }
    }
}

fn add(total: &mut Copied, more: Copied) {
    total.files += more.files;
    total.bytes += more.bytes;
    total.skipped.extend(more.skipped);
}

async fn upload(args: &Args, client: &QsshClient, sources: &[String], remote: &str) -> Result<Copied, Failure> {
    let mut total = Copied::default();
    if sources.len() > 1 && !copy::remote_is_dir(client, remote).await? {
        return Err(format!("{remote} must be a directory on the server to receive several sources").into());
    }
    for source in sources {
        let path = Path::new(source);
        let kind = tokio::fs::metadata(path).await.map_err(|e| format!("{source}: {e}"))?;
        if kind.is_dir() {
            if !args.recursive {
                return Err(format!("{source} is a directory: use -r to copy it with what it holds").into());
            }
            add(&mut total, copy::upload_tree(client, path, remote, args.preserve).await?);
        } else {
            total.bytes += copy::upload_file(client, path, remote, args.preserve).await?;
            total.files += 1;
        }
        if args.progress {
            eprintln!("qscp: {source} copied");
        }
    }
    Ok(total)
}

async fn download(args: &Args, client: &QsshClient, remote: &str, local: &Path) -> Result<Copied, Failure> {
    let mut total = Copied::default();
    if copy::remote_is_dir(client, remote).await? {
        if !args.recursive {
            return Err(format!("{remote} is a directory on the server: use -r to copy it with what it holds").into());
        }
        add(&mut total, copy::download_tree(client, remote, local, args.preserve).await?);
    } else {
        total.bytes += copy::download_file(client, remote, local, args.preserve).await?;
        total.files += 1;
    }
    if args.progress {
        eprintln!("qscp: {remote} copied");
    }
    Ok(total)
}

/// Connect as `qssh` does: the command line first, then the host's entry in
/// ~/.qssh/config (HostName, Port, User, host key policy), then defaults.
async fn connect(args: &Args, user: Option<String>, host: &str) -> Result<QsshClient, Failure> {
    let config_parser = ConfigParser::load_default().unwrap_or_else(|_| ConfigParser::parse("").unwrap());
    let host_config = config_parser.get_host_config(host);
    let username = user.or(host_config.user.clone()).unwrap_or_else(whoami::username);
    let port = args.port.or(host_config.port).unwrap_or(22222);
    let address = host_config.hostname.clone().unwrap_or_else(|| host.to_string());
    let strict_host_key_checking = match args.strict_host_key_checking.as_deref() {
        Some(value) => HostKeyChecking::parse(value)
            .ok_or("--strict-host-key-checking takes yes, ask or accept-new")?,
        None => host_config.strict_host_key_checking.unwrap_or(HostKeyChecking::Ask),
    };
    let config = QsshConfig {
        server: format!("{address}:{port}"),
        username,
        password: None,
        port_forwards: vec![],
        use_qkd: false,
        qkd_endpoint: None,
        qkd_cert_path: None,
        qkd_key_path: None,
        qkd_ca_path: None,
        pq_algorithm: PqAlgorithm::Falcon512,
        kex_algorithm: host_config.kex_algorithm.unwrap_or_default(),
        key_rotation_interval: 3600,
        security_tier: SecurityTier::default(),
        quantum_native: true,
        strict_host_key_checking,
        known_hosts_file: args.known_hosts.clone().or(host_config.user_known_hosts_file.clone()),
    };
    let mut client = QsshClient::new(config);
    client.connect().await.map_err(|e| format!("{address}:{port}: {e}"))?;
    Ok(client)
}
