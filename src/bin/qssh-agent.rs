//! QSSH Agent - Post-quantum SSH agent daemon

use clap::Parser;
use qssh::agent::QsshAgent;
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[clap(name = "qssh-agent")]
#[clap(about = "QSSH Agent - Manages post-quantum SSH keys")]
struct Args {
    /// Socket path
    #[clap(short = 's', long)]
    socket: Option<String>,

    /// Kill existing agent
    #[clap(short = 'k', long)]
    kill: bool,

    /// Run in foreground
    #[clap(short = 'D', long)]
    debug: bool,

    /// Output shell commands to set up environment
    #[clap(short = 'c', long)]
    csh_style: bool,

    /// The socket is bound already and is standard input: how the program
    /// starts the agent it leaves running.
    #[clap(long, hide = true)]
    inherited_socket: bool,
}

#[tokio::main]
async fn main() {
    let args = Args::parse();

    // Initialize logging
    if args.debug {
        env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("debug"))
            .init();
    } else {
        env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info"))
            .init();
    }

    if args.kill {
        // Kill existing agent
        let socket_path = PathBuf::from(args.socket.unwrap_or_else(|| {
            format!("/tmp/qssh-agent-{}/agent.sock", std::process::id())
        }));
        if socket_path.exists() {
            std::fs::remove_file(&socket_path).ok();
            println!("Agent killed");
        } else {
            eprintln!("No agent running");
        }
        return;
    }

    if args.inherited_socket {
        // The agent that was left running. Its socket was bound by the
        // program that printed its name, and is standard input here.
        let socket_path = PathBuf::from(args.socket.unwrap_or_default());
        let listener = match inherited_listener() {
            Ok(listener) => listener,
            Err(e) => {
                eprintln!("qssh-agent: no bound socket on standard input: {}", e);
                std::process::exit(1);
            }
        };
        serve(QsshAgent::new(socket_path), listener).await;
        return;
    }

    // The socket: the one that was given, or else in a new directory of
    // the agent's own. It is bound here, before anything is printed for
    // the shell to evaluate: the agent that is left running below has no
    // way to say that it could not have its socket. Until 0.8.1 only the
    // directory was settled here, and a name that somebody else had taken
    // first in a directory such as `/tmp` was printed all the same.
    let socket_path = match args.socket {
        Some(given) => PathBuf::from(given),
        None => match qssh::agent::new_socket_directory() {
            Ok(dir) => dir.join("agent.sock"),
            Err(e) => {
                eprintln!("qssh-agent: {}", e);
                std::process::exit(1);
            }
        },
    };
    let listener = match qssh::agent::bind_socket(&socket_path) {
        Ok(listener) => listener,
        Err(e) => {
            eprintln!("qssh-agent: {}", e);
            std::process::exit(1);
        }
    };

    if args.debug {
        serve(QsshAgent::new(socket_path), listener).await;
        return;
    }

    // Leave an agent running, with the bound socket as its standard input.
    use std::process::{Command, Stdio};
    let exe = std::env::current_exe().expect("Failed to get current exe");
    let mut cmd = Command::new(exe);
    cmd.arg("--inherited-socket")
        .arg("-s")
        .arg(&socket_path)
        .stdin(Stdio::from(std::os::fd::OwnedFd::from(listener)))
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    match cmd.spawn() {
        Ok(child) => {
            if args.csh_style {
                println!("setenv QSSH_AUTH_SOCK {};", socket_path.display());
            } else {
                println!("QSSH_AUTH_SOCK={}; export QSSH_AUTH_SOCK;", socket_path.display());
            }
            println!("echo Agent pid {};", child.id());
        }
        Err(e) => {
            let _ = std::fs::remove_file(&socket_path);
            eprintln!("qssh-agent: the agent could not be started: {}", e);
            std::process::exit(1);
        }
    }
}

/// The socket that the program bound for this agent: standard input.
fn inherited_listener() -> std::io::Result<std::os::unix::net::UnixListener> {
    use std::os::fd::AsFd;
    let listener = std::os::unix::net::UnixListener::from(std::io::stdin().as_fd().try_clone_to_owned()?);
    // Fails on anything that is not a socket.
    listener.local_addr()?;
    Ok(listener)
}

async fn serve(agent: QsshAgent, listener: std::os::unix::net::UnixListener) {
    // Start periodic cleanup of expired keys
    let agent_clone = agent.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(60)).await;
            agent_clone.cleanup_expired_keys().await;
        }
    });

    if let Err(e) = agent.serve(listener).await {
        eprintln!("Agent error: {}", e);
        std::process::exit(1);
    }
}
