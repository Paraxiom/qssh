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
// For the one test that runs on Linux only.
#[cfg(target_os = "linux")]
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const AGENT: &str = env!("CARGO_BIN_EXE_qssh-agent");
const KEYGEN: &str = env!("CARGO_BIN_EXE_qssh-keygen");
const ADD: &str = env!("CARGO_BIN_EXE_qssh-add");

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

/// The whole use of the agent with the programs alone: `qssh-keygen` writes
/// a key, `qssh-agent` is started as a shell starts it, `qssh-add` adds the
/// key from its file, and the agent signs with it. Until 0.8.1 `qssh-add`
/// could add no key that `qssh-keygen` wrote ("Unknown key type" for a
/// Falcon key, "Failed to decode private key" for a SPHINCS+ key), and
/// looked for the public file of `id.falcon` under `id.pub`.
#[test]
fn a_key_that_qssh_keygen_wrote_is_added_and_the_agent_signs_with_it() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("agent.sock");
    let out = Command::new(AGENT).arg("-s").arg(&socket).output().unwrap();
    let printed = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(printed.contains(&format!("QSSH_AUTH_SOCK={};", socket.display())), "{printed}");
    // The socket is bound before its name is printed.
    let bound = socket.exists();

    let mut failures = Vec::new();
    for (kind, file) in [("falcon512", "id.falcon"), ("sphincs+", "id_sphincs")] {
        let key = dir.path().join(file);
        let made = Command::new(KEYGEN)
            .args(["-t", kind, "-y", "-C", "someone@agent-test", "-f"])
            .arg(&key)
            .env("HOME", dir.path())
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(made.status.success(), "{}", String::from_utf8_lossy(&made.stderr));
        let added = Command::new(ADD)
            .arg(&key)
            .env("QSSH_AUTH_SOCK", &socket)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        if !added.status.success() {
            failures.push(format!("{kind}: {}", String::from_utf8_lossy(&added.stderr).trim()));
        }
    }
    let listed = Command::new(ADD).arg("-l").env("QSSH_AUTH_SOCK", &socket).output().unwrap();
    let listed = String::from_utf8_lossy(&listed.stdout).to_string();

    // The agent signs with each key, and the signature holds under the
    // public key of the file.
    let signed = tokio::runtime::Runtime::new().unwrap().block_on(async {
        let client = qssh::agent::AgentClient::with_socket(socket.clone());
        let mut kinds = Vec::new();
        for key in client.list_keys().await.unwrap_or_default() {
            let what = b"what the agent is asked to sign".to_vec();
            let Ok(signature) = client.sign(key.public_key.clone(), what.clone()).await else {
                continue;
            };
            let holds = match key.algorithm {
                qssh::PqAlgorithm::Falcon512 => qssh::crypto::verify_falcon512(&key.public_key, &what, &signature),
                qssh::PqAlgorithm::SphincsPlus => {
                    use signature::Verifier;
                    let public = slh_dsa::VerifyingKey::<slh_dsa::Sha2_128s>::try_from(key.public_key.as_slice());
                    let signature = slh_dsa::Signature::<slh_dsa::Sha2_128s>::try_from(signature.as_slice());
                    matches!((public, signature), (Ok(public), Ok(signature)) if public.verify(&what, &signature).is_ok())
                }
                _ => false,
            };
            if holds {
                kinds.push(format!("{:?} {}", key.algorithm, key.comment));
            }
        }
        kinds.sort();
        kinds
    });
    end_agent(&printed);

    assert!(failures.is_empty(), "qssh-add could not add a key that qssh-keygen wrote: {failures:?}");
    assert!(listed.contains("The agent has 2 key(s)"), "{listed}");
    assert_eq!(signed, ["Falcon512 someone@agent-test", "SphincsPlus someone@agent-test"]);
    assert!(bound, "the socket was not there yet when its name was printed");
}

/// A name the agent cannot have for its socket is said before anything is
/// printed for the shell. Here the name is taken by a socket that cannot
/// be removed (its directory is read-only), which is what a socket that
/// another account made first in `/tmp` is to the agent. Until 0.8.1 the
/// program printed `QSSH_AUTH_SOCK=<that name>` all the same: only the
/// agent it left running tried to bind, failed, and had nowhere to say so.
#[test]
fn a_socket_name_that_is_taken_is_said_before_anything_is_printed() {
    if unsafe { libc::geteuid() } == 0 {
        eprintln!("as root a read-only directory stops nothing: not tried");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let held = dir.path().join("held");
    std::fs::create_dir(&held).unwrap();
    let socket = held.join("agent.sock");
    let _taken = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    std::fs::set_permissions(&held, std::fs::Permissions::from_mode(0o555)).unwrap();

    let out = Command::new(AGENT).arg("-s").arg(&socket).output().unwrap();
    let printed = String::from_utf8_lossy(&out.stdout).to_string();
    end_agent(&printed);
    std::fs::set_permissions(&held, std::fs::Permissions::from_mode(0o700)).unwrap();

    assert!(
        !printed.contains("QSSH_AUTH_SOCK"),
        "the shell was given the name of a socket that the agent could not have: {printed}"
    );
    assert!(!out.status.success());
}

/// A file that is no socket is not removed to make room for the agent's
/// socket. Until 0.8.1 whatever was under the name given with `-s` was
/// removed.
#[test]
fn a_file_under_the_sockets_name_is_left_alone() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("notes.txt");
    std::fs::write(&file, "kept").unwrap();

    let out = Command::new(AGENT).arg("-s").arg(&file).output().unwrap();
    let printed = String::from_utf8_lossy(&out.stdout).to_string();
    end_agent(&printed);

    assert_eq!(std::fs::read(&file).ok().as_deref(), Some(&b"kept"[..]), "the file was replaced");
    assert!(!printed.contains("QSSH_AUTH_SOCK"), "{printed}");
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("not a socket of yours"));
}

/// The agent's socket is its owner's alone from the moment it is there.
/// Until 0.8.1 it was made with the account's file mask and restricted
/// afterwards; in between, under a mask of 000 and in a directory that
/// others may enter, anyone could connect, and that connection was served
/// once the agent started.
///
/// The moment is made long enough to look at with `strace`, which delays
/// the call that restricts the socket by three seconds. Without `strace`,
/// or where it may not trace, the test tries nothing and says so.
#[test]
#[cfg(target_os = "linux")]
fn the_socket_is_its_owners_alone_from_the_moment_it_is_made() {
    if !Command::new("strace").arg("-V").stdout(Stdio::null()).stderr(Stdio::null()).status().is_ok_and(|s| s.success()) {
        eprintln!("no strace on this machine: not tried");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    let socket = dir.path().join("agent.sock");
    let mut agent = Command::new("sh")
        .arg("-c")
        .arg(
            "umask 000; exec strace -f -o /dev/null -e trace=chmod,fchmodat \
             -e inject=chmod,fchmodat:delay_enter=3000000 \"$0\" -D -s \"$1\"",
        )
        .arg(AGENT)
        .arg(&socket)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        // A group of its own: ending `strace` alone would leave the agent.
        .process_group(0)
        .spawn()
        .unwrap();

    let started = Instant::now();
    let mode = loop {
        if let Ok(meta) = std::fs::symlink_metadata(&socket) {
            break Some(meta.permissions().mode() & 0o777);
        }
        if agent.try_wait().unwrap().is_some() || started.elapsed() > Duration::from_secs(20) {
            break None;
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    unsafe { libc::kill(-(agent.id() as i32), libc::SIGKILL) };
    let _ = agent.wait();

    let Some(mode) = mode else {
        eprintln!("strace could not start the agent here: not tried");
        return;
    };
    assert_eq!(
        mode & 0o077,
        0,
        "the socket was made with mode {mode:o}: until it is restricted, others can connect to the agent"
    );
}
