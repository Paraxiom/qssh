//! qssh called the way ssh is called, against a real server started in
//! this test, by hand and by the real `git` and `rsync` of this machine.
//!
//! Until 0.7.0 qssh took a command only as `-c 'command'`, and none of
//! ssh's own options. The tools that ride on ssh (git, rsync, scripts) run
//! `ssh [options] host command arguments`: they could not ride on qssh.
//!
//! The server reads its keys from `QSSH_AUTH_PATH` and the programs their
//! identity from `$HOME`: both are process wide, so this file holds a
//! single test.

use base64::Engine;
use qssh::account::Account;
use qssh::crypto::PqKeyExchange;
use qssh::server::{QsshServer, QsshServerConfig};
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

const QSSH: &str = env!("CARGO_BIN_EXE_qssh");

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

/// What a program printed and how it ended.
struct Ran {
    out: Vec<u8>,
    err: String,
    status: i32,
}

/// Run a program to its end, with `input` as its input, within two minutes.
async fn run(mut command: Command, input: &[u8]) -> Ran {
    let what = format!("{:?}", command.as_std());
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("the program could not be started");
    let mut stdin = child.stdin.take().unwrap();
    let input = input.to_vec();
    let feeding = tokio::spawn(async move {
        let _ = stdin.write_all(&input).await;
    });
    let output = tokio::time::timeout(Duration::from_secs(120), child.wait_with_output())
        .await
        .unwrap_or_else(|_| panic!("did not end within two minutes: {what}"))
        .unwrap();
    feeding.abort();
    Ran {
        out: output.stdout,
        err: String::from_utf8_lossy(&output.stderr).into_owned(),
        status: output.status.code().unwrap_or(-1),
    }
}

/// Run a program whose output is read slowly (16 KiB, then a pause), as a
/// program at the end of a pipe may read it. What it printed and how it
/// ended.
async fn run_read_slowly(mut command: Command) -> (Vec<u8>, i32) {
    use tokio::io::AsyncReadExt;
    let what = format!("{:?}", command.as_std());
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .expect("the program could not be started");
    let mut stdout = child.stdout.take().unwrap();
    let work = async {
        let mut out = Vec::new();
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            let n = stdout.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            out.extend_from_slice(&buf[..n]);
            tokio::time::sleep(Duration::from_millis(3)).await;
        }
        let status = child.wait().await.unwrap();
        (out, status.code().unwrap_or(-1))
    };
    tokio::time::timeout(Duration::from_secs(120), work)
        .await
        .unwrap_or_else(|_| panic!("did not end within two minutes: {what}"))
}

fn qssh(args: &[&str]) -> Command {
    let mut command = Command::new(QSSH);
    command.args(args);
    command
}

fn tool(name: &str, dir: &Path, args: &[&str]) -> Command {
    let mut command = Command::new(name);
    command.current_dir(dir).args(args);
    command
}

/// Bytes that are not text and differ with the seed.
fn contents(len: usize, seed: u32) -> Vec<u8> {
    let mut x = seed.wrapping_mul(2654435761).wrapping_add(1);
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            (x >> 8) as u8
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn qssh_is_called_as_ssh_is_and_carries_git_and_rsync() {
    let home = tempfile::tempdir().unwrap();
    std::env::set_var("HOME", home.path());
    std::env::set_var("QSSH_AUDIT_LOG", home.path().join("audit.jsonl"));
    let me = Account::lookup(&whoami::username()).unwrap();

    let user_key = PqKeyExchange::new().unwrap();
    let b64 = base64::engine::general_purpose::STANDARD;
    let dir = home.path().join(".qssh");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("id_qssh"),
        format!(
            "-----BEGIN QSSH PRIVATE KEY-----\nAlgorithm: Falcon-512\n{}\n-----END QSSH PRIVATE KEY-----\n",
            b64.encode(&user_key.falcon_sk)
        ),
    )
    .unwrap();
    let public = b64.encode(&user_key.falcon_pk);
    std::fs::write(dir.join("id_qssh.pub"), format!("qssh-falcon512 {public} t@h\n")).unwrap();
    let auth_base = home.path().join("server-side");
    let key_file = auth_base.join(&me.name).join(".qssh").join("authorized_keys");
    std::fs::create_dir_all(key_file.parent().unwrap()).unwrap();
    std::fs::write(&key_file, format!("qssh-falcon512 {public} t@h\n")).unwrap();
    std::env::set_var("QSSH_AUTH_PATH", &auth_base);

    let port = free_port();
    let server = QsshServer::new(QsshServerConfig::new(&format!("127.0.0.1:{}", port)).unwrap());
    let _server_task = tokio::spawn(async move { server.start().await });
    tokio::time::sleep(Duration::from_millis(300)).await;


    let port_text = port.to_string();
    let at = format!("{}@127.0.0.1", me.name);
    let pin = "StrictHostKeyChecking=accept-new";

    // 1. Told to ask nothing, with a server whose key is not known yet:
    //    refused, at once, without a question.
    let ran = run(qssh(&["-p", &port_text, "-o", "BatchMode=yes", &at, "echo in"]), b"").await;
    assert!(ran.status != 0 && ran.out.is_empty(), "an unknown server was trusted without asking: {}", ran.err);

    // 2. `qssh host command arguments`: the words are the command, the
    //    ones that look like options too, and its status is ours.
    let ran = run(qssh(&["-p", &port_text, "-o", pin, &at, "echo", "--server", "-v", ".", "two  words"]), b"").await;
    assert_eq!((ran.status, String::from_utf8_lossy(&ran.out).as_ref()), (0, "--server -v . two words\n"), "{}", ran.err);
    let ran = run(qssh(&["-p", &port_text, &at, "exit", "7"]), b"").await;
    assert_eq!(ran.status, 7, "{}", ran.err);

    // 3. The account with -l, the port and the account with -o, and
    //    settings qssh does not have accepted without a word.
    let ran = run(qssh(&["-l", &me.name, "-p", &port_text, "127.0.0.1", "echo", "by -l"]), b"").await;
    assert_eq!((ran.status, ran.out.as_slice()), (0, &b"by -l\n"[..]), "{}", ran.err);
    let ran = run(
        qssh(&[
            "-o", &format!("Port={port_text}"), "-o", &format!("User={}", me.name),
            "-o", "SendEnv=GIT_PROTOCOL", "-o", "ServerAliveInterval=30", "-o", "BatchMode=yes",
            "-x", "-a", "-T", "-q", "127.0.0.1", "echo", "by -o",
        ]),
        b"",
    )
    .await;
    assert_eq!((ran.status, ran.out.as_slice(), ran.err.as_str()), (0, &b"by -o\n"[..], ""));

    // 4. The command's input is ours, bytes as they are; with -n it has none.
    let sent = contents(700_000, 5);
    let ran = run(qssh(&["-p", &port_text, &at, "cat"]), &sent).await;
    assert!(ran.status == 0 && ran.out == sent, "the input did not come back as sent");
    let ran = run(qssh(&["-n", "-p", &port_text, &at, "cat"]), &sent).await;
    assert!(ran.status == 0 && ran.out.is_empty(), "-n did not keep our input from the command");

    //    A reader slower than the command: qssh does not leave before the
    //    last of the output has been written out.
    let (out, status) = run_read_slowly(qssh(&["-p", &port_text, &at, "head -c 3000000 /dev/zero; exit 3"])).await;
    assert_eq!((out.len(), status), (3_000_000, 3), "the end of the output was lost");

    // 5. The form qssh always had still works, and the two together are
    //    refused before anything is tried.
    let ran = run(qssh(&["-p", &port_text, &at, "-c", "echo old form"]), b"").await;
    assert_eq!((ran.status, ran.out.as_slice()), (0, &b"old form\n"[..]), "{}", ran.err);
    let ran = run(qssh(&["-p", &port_text, "-c", "echo one", &at, "echo", "two"]), b"").await;
    assert!(ran.status != 0 && ran.out.is_empty(), "a command given twice was run");

    // 6. -G says where a command line leads, and connects to nothing.
    let ran = run(qssh(&["-G", "-p", "1", "-l", "someone", "no.such.host.invalid"]), b"").await;
    assert_eq!(
        (ran.status, String::from_utf8_lossy(&ran.out).as_ref()),
        (0, "user someone\nhostname no.such.host.invalid\nport 1\n")
    );

    // ── git, through qssh ─────────────────────────────────────────────
    let work = home.path().join("work");
    std::fs::create_dir_all(&work).unwrap();
    let git_env = |command: &mut Command| {
        command
            .env("GIT_SSH_COMMAND", format!("{QSSH} -o {pin}"))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_TERMINAL_PROMPT", "0");
    };
    let git = |dir: &Path, args: &[&str]| {
        let mut command = tool("git", dir, &[&["-c", "user.name=t", "-c", "user.email=t@h", "-c", "init.defaultBranch=main"], args].concat());
        git_env(&mut command);
        command
    };
    let must = |ran: Ran, what: &str| {
        assert_eq!(ran.status, 0, "{what} failed: {}", ran.err);
        ran
    };
    let bare = home.path().join("kept.git");
    must(run(git(&work, &["init", "--bare", bare.to_str().unwrap()]), b"").await, "git init --bare");
    let seed = work.join("seed");
    must(run(git(&work, &["init", "seed"]), b"").await, "git init");
    let big = contents(3_000_000, 9);
    std::fs::write(seed.join("big.bin"), &big).unwrap();
    std::fs::write(seed.join("note.txt"), "carried by qssh\n").unwrap();
    must(run(git(&seed, &["add", "."]), b"").await, "git add");
    must(run(git(&seed, &["commit", "-q", "-m", "first"]), b"").await, "git commit");
    let url = format!("ssh://{}@127.0.0.1:{}{}", me.name, port, bare.display());

    // 7. A push, a listing and a whole clone, each through qssh; what
    //    comes out of the clone is what went into the push.
    must(run(git(&seed, &["push", "-q", &url, "HEAD:refs/heads/main"]), b"").await, "git push through qssh");
    let listed = must(run(git(&work, &["ls-remote", &url, "refs/heads/main"]), b"").await, "git ls-remote through qssh");
    let head = must(run(git(&seed, &["rev-parse", "HEAD"]), b"").await, "git rev-parse");
    assert!(
        String::from_utf8_lossy(&listed.out).starts_with(String::from_utf8_lossy(&head.out).trim()),
        "the server does not list the commit that was pushed"
    );
    must(run(git(&work, &["clone", "-q", &url, "cloned"]), b"").await, "git clone through qssh");
    let cloned = work.join("cloned");
    assert!(std::fs::read(cloned.join("big.bin")).unwrap() == big, "the clone's file differs from the one pushed");
    must(run(git(&cloned, &["fsck", "--strict"]), b"").await, "git fsck of the clone");
    //    A second commit, pushed from the clone and fetched by the first.
    std::fs::write(cloned.join("note.txt"), "carried by qssh, twice\n").unwrap();
    must(run(git(&cloned, &["commit", "-q", "-am", "second"]), b"").await, "git commit in the clone");
    must(run(git(&cloned, &["push", "-q", "origin", "HEAD:refs/heads/main"]), b"").await, "git push from the clone");
    must(run(git(&seed, &["pull", "-q", &url, "main"]), b"").await, "git pull through qssh");
    assert_eq!(std::fs::read_to_string(seed.join("note.txt")).unwrap(), "carried by qssh, twice\n");

    // ── rsync, through qssh ───────────────────────────────────────────
    let tree = work.join("tree");
    std::fs::create_dir_all(tree.join("sub dir")).unwrap();
    std::fs::write(tree.join("a.bin"), contents(2_000_000, 11)).unwrap();
    std::fs::write(tree.join("sub dir").join("a name with spaces.txt"), "inside\n").unwrap();
    std::fs::write(tree.join("empty"), "").unwrap();
    let there = home.path().join("received");
    let rsh = format!("{QSSH} -p {port_text} -o {pin}");
    let rsync = |args: &[&str]| tool("rsync", &work, &[&["-a", "-e", &rsh], args].concat());

    // 8. A tree sent, changed, sent again, and brought back: the same
    //    files on the three sides.
    let remote = format!("{}@127.0.0.1:{}/", me.name, there.display());
    must(run(rsync(&["tree/", &remote]), b"").await, "rsync to the server through qssh");
    must(run(tool("diff", &work, &["-r", "tree", there.to_str().unwrap()]), b"").await, "what rsync sent differs");
    std::fs::write(tree.join("a.bin"), contents(2_100_000, 12)).unwrap();
    std::fs::remove_file(tree.join("empty")).unwrap();
    must(run(rsync(&["--delete", "tree/", &remote]), b"").await, "rsync again, with a deletion");
    must(run(tool("diff", &work, &["-r", "tree", there.to_str().unwrap()]), b"").await, "what rsync sent the second time differs");
    must(run(rsync(&[&remote, "back/"]), b"").await, "rsync from the server through qssh");
    must(run(tool("diff", &work, &["-r", "tree", "back"]), b"").await, "what rsync brought back differs");
}
