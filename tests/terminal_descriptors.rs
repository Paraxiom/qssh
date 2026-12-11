//! A session's terminal is not handed to the processes of other sessions.
//!
//! Until 0.8.0 `qsshd` held both sides of each terminal on descriptors that
//! every process it started later inherited: a command run by another
//! connection (by another account, on a daemon that runs as root) held the
//! controlling side of the terminal, and could read what its user saw and
//! type into their shell.
//!
//! One test in this file: it looks at every descriptor a child inherits, so
//! no other test may open a terminal in this process meanwhile.

#![cfg(target_os = "linux")]

use qssh::pty_thread::PtyThread;
use std::process::{Command, Stdio};

/// What a process started now holds open, as `ls -l /proc/self/fd` shows it.
fn inherited() -> String {
    let listed = Command::new("ls")
        .args(["-l", "/proc/self/fd"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .unwrap();
    String::from_utf8_lossy(&listed.stdout).into_owned()
}

fn holds_a_terminal(descriptors: &str) -> bool {
    descriptors.contains("ptmx") || descriptors.contains("/dev/pts/")
}

#[test]
fn a_process_started_beside_a_session_does_not_inherit_its_terminal() {
    assert!(!holds_a_terminal(&inherited()), "this test must start without a terminal");

    // A session's terminal, as `ShellSessionThread::new` opens it...
    let pty = PtyThread::new().unwrap();
    let before_its_shell = inherited();
    assert!(
        !holds_a_terminal(&before_its_shell),
        "a process started while a session was being set up inherited its terminal:\n{before_its_shell}"
    );

    // ...and as it stays for the whole session, once its two threads run.
    let (to_pty, _from_pty, shell_side, _written) = pty.start_threads();
    let during_the_session = inherited();
    assert!(
        !holds_a_terminal(&during_the_session),
        "a process started during a session inherited its terminal:\n{during_the_session}"
    );

    unsafe { libc::close(shell_side) };
    drop(to_pty);
}
