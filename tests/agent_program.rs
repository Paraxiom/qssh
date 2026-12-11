//! What `qssh-agent` prints for the shell to evaluate (`eval $(qssh-agent)`).
//!
//! The program prints `QSSH_AUTH_SOCK=...` and leaves an agent running
//! that has no output any more. If only that agent decides whether the
//! socket's directory can be trusted, a refusal is seen by nobody: the
//! shell is left with the name of a socket in a directory somebody else
//! controls, and `qssh-add` sends the private key to whoever listens
//! there. And a directory named after the process number can be made
//! beforehand by anyone.

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, Instant};

const AGENT: &str = env!("CARGO_BIN_EXE_qssh-agent");

/// The process numbers in the `echo Agent pid <n>;` lines.
fn pids(printed: &str) -> Vec<i32> {
    printed
        .lines()
        .filter_map(|line| line.strip_prefix("echo Agent pid ")?.trim_end_matches(';').parse().ok())
        .collect()
}

/// Ends the agent that was left running: the last process number printed.
fn end_agent(printed: &str) {
    if let Some(pid) = pids(printed).last() {
        unsafe { libc::kill(*pid, libc::SIGTERM) };
    }
}

#[test]
fn the_shell_is_not_given_a_socket_whose_directory_the_agent_refuses() {
    let dir = tempfile::tempdir().unwrap();
    // A directory that everyone may write: somebody else's, as far as the agent can tell.
    let open = dir.path().join("open");
    std::fs::create_dir(&open).unwrap();
    std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o777)).unwrap();

    let out = Command::new(AGENT).arg("-s").arg(open.join("agent.sock")).output().unwrap();
    let printed = String::from_utf8_lossy(&out.stdout).to_string();
    end_agent(&printed);
    assert!(
        !printed.contains("QSSH_AUTH_SOCK"),
        "the shell was given a socket in a directory the agent refuses: {printed}"
    );
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("Give a directory of your own"));
}

#[test]
fn the_agents_own_directory_is_new_and_cannot_be_named_beforehand() {
    let out = Command::new(AGENT).output().unwrap();
    let printed = String::from_utf8_lossy(&out.stdout).to_string();
    let socket: Option<PathBuf> = printed
        .lines()
        .find_map(|line| line.strip_prefix("QSSH_AUTH_SOCK=")?.split(';').next().map(PathBuf::from));
    let socket = socket.unwrap_or_else(|| panic!("no socket was named: {printed}"));
    let directory = socket.parent().unwrap().to_path_buf();
    // Until the agent serves.
    let until = Instant::now() + Duration::from_secs(10);
    while !socket.exists() && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(50));
    }
    let served = socket.exists();
    let mode = std::fs::metadata(&directory).map(|m| m.permissions().mode() & 0o777);
    end_agent(&printed);
    std::thread::sleep(Duration::from_millis(200));
    let _ = std::fs::remove_file(&socket);
    let _ = std::fs::remove_dir(&directory);

    assert!(served, "the agent does not serve at {}", socket.display());
    assert_eq!(mode.unwrap(), 0o700);
    for pid in pids(&printed) {
        assert_ne!(
            directory,
            PathBuf::from(format!("/tmp/qssh-agent-{pid}")),
            "the directory is named after a process number, which anyone can make beforehand"
        );
    }
}
