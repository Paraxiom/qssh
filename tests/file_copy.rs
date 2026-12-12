//! File copy over the command path, against a real server started in this
//! test: the library (`qssh::copy`) and the `qscp` program.
//!
//! Until 0.6.0 `qscp` used the SFTP subsystem (refused to every account but
//! root under a root server), read whole files into memory, and built a
//! remote `mkdir -p` from an unquoted name.
//!
//! The client reads its identity from `$HOME`, which is process wide, so
//! this file holds a single test.

use base64::Engine;
use qssh::account::Account;
use qssh::copy::{self, Attributes};
use qssh::crypto::PqKeyExchange;
use qssh::server::{QsshServer, QsshServerConfig};
use qssh::{HostKeyChecking, QsshClient, QsshConfig};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::{Duration, UNIX_EPOCH};

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

async fn login(port: u16, username: &str, known_hosts: &Path) -> QsshClient {
    let config = QsshConfig {
        server: format!("127.0.0.1:{}", port),
        username: username.to_string(),
        strict_host_key_checking: HostKeyChecking::AcceptNew,
        known_hosts_file: Some(known_hosts.to_path_buf()),
        ..QsshConfig::default()
    };
    let mut client = QsshClient::new(config);
    tokio::time::timeout(Duration::from_secs(120), client.connect())
        .await
        .expect("login did not finish")
        .expect("login failed");
    client
}

/// Bytes that are not text and do not repeat with the chunk size.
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

fn mode(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

fn mtime(path: &Path) -> u64 {
    std::fs::metadata(path).unwrap().modified().unwrap().duration_since(UNIX_EPOCH).unwrap().as_secs()
}

/// Every name under `dir` that holds a partial copy.
fn leftovers(dir: &Path) -> Vec<String> {
    let mut found = Vec::new();
    let mut pending = vec![dir.to_path_buf()];
    while let Some(d) = pending.pop() {
        for entry in std::fs::read_dir(&d).unwrap() {
            let entry = entry.unwrap();
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.contains(".qscp-part.") {
                found.push(name);
            }
            if entry.file_type().unwrap().is_dir() {
                pending.push(entry.path());
            }
        }
    }
    found
}

/// The files under `dir`, by relative name, with their contents.
fn tree(dir: &Path) -> std::collections::BTreeMap<String, Vec<u8>> {
    let mut found = std::collections::BTreeMap::new();
    let mut pending = vec![dir.to_path_buf()];
    while let Some(d) = pending.pop() {
        for entry in std::fs::read_dir(&d).unwrap() {
            let entry = entry.unwrap();
            let relative = entry.path().strip_prefix(dir).unwrap().to_string_lossy().into_owned();
            let kind = entry.file_type().unwrap();
            if kind.is_dir() {
                found.insert(format!("{relative}/"), Vec::new());
                pending.push(entry.path());
            } else if kind.is_file() {
                found.insert(relative, std::fs::read(entry.path()).unwrap());
            }
        }
    }
    found
}

#[tokio::test(flavor = "multi_thread")]
async fn files_and_directories_are_copied_whole_both_ways() {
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
    let known_hosts = home.path().join("known_hosts");
    let auth_base = home.path().join("server-side");
    let key_file = auth_base.join(&me.name).join(".qssh").join("authorized_keys");
    std::fs::create_dir_all(key_file.parent().unwrap()).unwrap();
    std::fs::write(&key_file, format!("qssh-falcon512 {public} t@h\n")).unwrap();
    std::env::set_var("QSSH_AUTH_PATH", &auth_base);

    let port = free_port();
    let server = QsshServer::new(QsshServerConfig::new(&format!("127.0.0.1:{}", port)).unwrap());
    let _server_task = tokio::spawn(async move { server.start().await });
    tokio::time::sleep(Duration::from_millis(300)).await;
    let mut client = login(port, &me.name, &known_hosts).await;

    // "here" is this side, "there" is the server's side (the same machine,
    // reached only through the server).
    let here = home.path().join("here");
    let there = home.path().join("there");
    std::fs::create_dir_all(&here).unwrap();
    std::fs::create_dir_all(&there).unwrap();
    let there_text = there.to_string_lossy().into_owned();

    // 1. A file of 3 MB that is not text: to the server under a new name,
    //    and back. Byte for byte, with no partial copy left behind.
    let big = contents(3 * 1024 * 1024 + 17, 1);
    std::fs::write(here.join("big.bin"), &big).unwrap();
    let sent = copy::upload_file(&client, &here.join("big.bin"), &format!("{there_text}/big-copy.bin"), false)
        .await
        .unwrap();
    assert_eq!(sent, big.len() as u64);
    assert!(std::fs::read(there.join("big-copy.bin")).unwrap() == big, "the copy on the server differs");
    let got = copy::download_file(&client, &format!("{there_text}/big-copy.bin"), &here.join("big-back.bin"), false)
        .await
        .unwrap();
    assert_eq!(got, big.len() as u64);
    assert!(std::fs::read(here.join("big-back.bin")).unwrap() == big, "the copy that came back differs");
    assert!(leftovers(home.path()).is_empty(), "{:?}", leftovers(home.path()));

    // 1b. While it arrives, a copy to the server is under a name that could
    //     not be known beforehand: sixteen hexadecimal digits that the
    //     server draws, and two copies do not get the same. In 0.8.0 the
    //     name ended in the shell's process number, and a FIFO made first
    //     under that name was written into.
    let mut words = Vec::new();
    for round in 0..2 {
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let watcher = {
            let (stop, there) = (stop.clone(), there.clone());
            std::thread::spawn(move || {
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    let found = std::fs::read_dir(&there).ok().and_then(|entries| {
                        entries
                            .flatten()
                            .map(|entry| entry.file_name().to_string_lossy().into_owned())
                            .find(|name| name.starts_with("in-progress.bin.qscp-part."))
                    });
                    if found.is_some() {
                        return found;
                    }
                    std::thread::sleep(Duration::from_micros(200));
                }
                None
            })
        };
        copy::upload_file(&client, &here.join("big.bin"), &format!("{there_text}/in-progress.bin"), false)
            .await
            .unwrap();
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let name = watcher
            .join()
            .unwrap()
            .unwrap_or_else(|| panic!("the copy in progress was not seen (round {round})"));
        let word = name.rsplit('.').next().unwrap().to_string();
        assert!(
            word.len() == 16 && word.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "the copy in progress has a name that can be predicted: {name}"
        );
        words.push(word);
    }
    assert_ne!(words[0], words[1], "two copies arrived under the same name");
    assert!(std::fs::read(there.join("in-progress.bin")).unwrap() == big);
    assert!(leftovers(home.path()).is_empty(), "{:?}", leftovers(home.path()));

    // 2. Into a directory, the name is kept, whatever it holds: spaces, a
    //    quote, and text a shell would run if the name were not quoted.
    let trap = me.home.join(format!("qscp-test-must-not-exist-{}", std::process::id()));
    let odd = format!("it's a $(touch {}) `id`; name.txt", trap.display()).replace('/', "_");
    std::fs::write(here.join(&odd), b"odd name\n").unwrap();
    copy::upload_file(&client, &here.join(&odd), &there_text, false).await.unwrap();
    assert_eq!(std::fs::read(there.join(&odd)).unwrap(), b"odd name\n");
    std::fs::create_dir_all(here.join("in")).unwrap();
    copy::download_file(&client, &format!("{there_text}/{odd}"), &here.join("in"), false).await.unwrap();
    assert_eq!(std::fs::read(here.join("in").join(&odd)).unwrap(), b"odd name\n");
    assert!(!trap.exists(), "a file name was run as a command on the server");

    // 3. Permissions and time. With `preserve` the copy has the file's;
    //    without it, an executable stays executable.
    let script = here.join("tool.sh");
    std::fs::write(&script, b"#!/bin/sh\necho tool\n").unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o750)).unwrap();
    let then = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    std::fs::File::options().write(true).open(&script).unwrap().set_modified(then).unwrap();
    copy::upload_file(&client, &script, &format!("{there_text}/tool-exact.sh"), true).await.unwrap();
    assert_eq!(mode(&there.join("tool-exact.sh")), 0o750);
    assert_eq!(mtime(&there.join("tool-exact.sh")), 1_700_000_000);
    copy::upload_file(&client, &script, &format!("{there_text}/tool-plain.sh"), false).await.unwrap();
    assert_ne!(mode(&there.join("tool-plain.sh")) & 0o100, 0, "the copy of an executable is not executable");
    assert_ne!(mtime(&there.join("tool-plain.sh")), 1_700_000_000);
    copy::download_file(&client, &format!("{there_text}/tool-exact.sh"), &here.join("tool-back.sh"), true)
        .await
        .unwrap();
    assert_eq!(mode(&here.join("tool-back.sh")), 0o750);
    assert_eq!(mtime(&here.join("tool-back.sh")), 1_700_000_000);
    copy::download_file(&client, &format!("{there_text}/tool-exact.sh"), &here.join("tool-back-plain.sh"), false)
        .await
        .unwrap();
    assert_ne!(mode(&here.join("tool-back-plain.sh")) & 0o100, 0);
    //    A file that is its owner's alone stays so, both ways, without
    //    `preserve`: the copy has the file's permissions less the file
    //    mask, as with `scp`. (Until 0.8.0 it got the account's defaults
    //    and arrived readable by everyone.)
    let secret = here.join("secret.txt");
    std::fs::write(&secret, b"for its owner alone\n").unwrap();
    std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o600)).unwrap();
    copy::upload_file(&client, &secret, &format!("{there_text}/secret-there.txt"), false).await.unwrap();
    assert_eq!(mode(&there.join("secret-there.txt")), 0o600, "a private file arrived on the server open to others");
    copy::download_file(&client, &format!("{there_text}/secret-there.txt"), &here.join("secret-back.txt"), false)
        .await
        .unwrap();
    assert_eq!(mode(&here.join("secret-back.txt")), 0o600, "a private file arrived here open to others");
    assert_eq!(std::fs::read(here.join("secret-back.txt")).unwrap(), b"for its owner alone\n");
    // A file older than 1970 is received like any other, with 1970 as
    // its time when the time is asked for.
    let old = there.join("old.txt");
    std::fs::write(&old, b"old\n").unwrap();
    let long_ago = UNIX_EPOCH - Duration::from_secs(315_619_200);
    std::fs::File::options().write(true).open(&old).unwrap().set_modified(long_ago).unwrap();
    for (name, preserve) in [("old-back.txt", false), ("old-back-exact.txt", true)] {
        let got = copy::download_file(&client, &format!("{there_text}/old.txt"), &here.join(name), preserve).await;
        assert!(got.is_ok(), "a file older than 1970 was not received: {got:?}");
        assert_eq!(std::fs::read(here.join(name)).unwrap(), b"old\n");
    }
    assert_eq!(mtime(&here.join("old-back-exact.txt")), 0);

    // 4. What cannot be copied is an error, and leaves nothing behind.
    let missing = copy::download_file(&client, &format!("{there_text}/no-such-file"), &here.join("nothing"), false).await;
    assert!(missing.is_err());
    assert!(!here.join("nothing").exists());
    let nowhere = copy::upload_file(&client, &here.join("big.bin"), &format!("{there_text}/no-such-dir/x"), false).await;
    assert!(nowhere.is_err());
    let a_dir = copy::download_file(&client, &there_text, &here.join("nothing"), false).await;
    let said = a_dir.expect_err("a directory was copied as a file").to_string();
    assert!(said.contains("not a regular file"), "{said}");
    //    A file that is there and cannot be read: the server's refusal is
    //    the error, and no empty file stands in for it. (Root reads
    //    everything, so this says nothing when the test runs as root.)
    if me.uid != 0 {
        std::fs::write(there.join("sealed.bin"), b"sealed\n").unwrap();
        std::fs::set_permissions(there.join("sealed.bin"), std::fs::Permissions::from_mode(0o000)).unwrap();
        let sealed = copy::download_file(&client, &format!("{there_text}/sealed.bin"), &here.join("sealed-copy"), false).await;
        assert!(sealed.is_err(), "a file that cannot be read was copied");
        assert!(!here.join("sealed-copy").exists(), "an empty file stands in for the one that could not be read");
        std::fs::set_permissions(there.join("sealed.bin"), std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    assert!(leftovers(home.path()).is_empty(), "{:?}", leftovers(home.path()));

    // 5. A copy cut short does not replace the file that was there: 1000
    //    bytes are announced and 400 arrive.
    std::fs::write(there.join("kept.txt"), b"the old contents\n").unwrap();
    let short = contents(400, 2);
    let mut input: &[u8] = &short;
    let cut = copy::upload_stream(&client, &mut input, 1000, "kept.txt", &format!("{there_text}/kept.txt"), None, false).await;
    let said = cut.expect_err("a copy of 400 bytes out of 1000 was accepted").to_string();
    assert!(said.contains("incomplete: 400 of 1000"), "{said}");
    assert_eq!(std::fs::read(there.join("kept.txt")).unwrap(), b"the old contents\n");
    assert!(leftovers(home.path()).is_empty(), "{:?}", leftovers(home.path()));
    //    The same call with what it announces replaces it.
    let mut input: &[u8] = &short;
    let exact = Some(Attributes { mode: 0o600, mtime: 1_600_000_000 });
    copy::upload_stream(&client, &mut input, 400, "kept.txt", &format!("{there_text}/kept.txt"), exact, false)
        .await
        .unwrap();
    assert!(std::fs::read(there.join("kept.txt")).unwrap() == short);
    assert_eq!(mode(&there.join("kept.txt")), 0o600);
    assert_eq!(mtime(&there.join("kept.txt")), 1_600_000_000);

    // 6. A directory with everything in it, there and back: files at
    //    several depths, an empty directory, an empty file, an odd name. A
    //    link is not followed, and is reported.
    let project = here.join("project");
    std::fs::create_dir_all(project.join("src/deep/deeper")).unwrap();
    std::fs::create_dir_all(project.join("empty dir")).unwrap();
    std::fs::write(project.join("README"), b"read me\n").unwrap();
    std::fs::write(project.join("src/main.rs"), contents(70_000, 3)).unwrap();
    std::fs::write(project.join("src/deep/deeper/leaf.bin"), contents(20_000, 4)).unwrap();
    std::fs::write(project.join("src/deep/it's here.txt"), b"quoted\n").unwrap();
    std::fs::write(project.join("empty"), b"").unwrap();
    std::os::unix::fs::symlink("/etc/hosts", project.join("a-link")).unwrap();
    let original = tree(&project);
    assert_eq!(original.len(), 9, "{:?}", original.keys());

    // The destination does not exist: it becomes the copy.
    let up = copy::upload_tree(&client, &project, &format!("{there_text}/project-copy"), false).await.unwrap();
    assert_eq!(up.files, 5);
    assert_eq!(up.skipped.len(), 1, "{:?}", up.skipped);
    assert!(up.skipped[0].contains("a-link"));
    assert!(tree(&there.join("project-copy")) == original, "the directory on the server differs");
    // The destination is a directory: the copy goes inside, under its name.
    std::fs::create_dir_all(there.join("holder")).unwrap();
    copy::upload_tree(&client, &project, &format!("{there_text}/holder"), false).await.unwrap();
    assert!(tree(&there.join("holder/project")) == original);

    let down = copy::download_tree(&client, &format!("{there_text}/project-copy"), &here.join("project-back"), false)
        .await
        .unwrap();
    assert_eq!(down.files, 5);
    assert!(tree(&here.join("project-back")) == original, "the directory that came back differs");
    std::fs::create_dir_all(here.join("holder")).unwrap();
    copy::download_tree(&client, &format!("{there_text}/project-copy"), &here.join("holder"), false).await.unwrap();
    assert!(tree(&here.join("holder/project-copy")) == original);
    assert!(leftovers(home.path()).is_empty(), "{:?}", leftovers(home.path()));
    client.disconnect().await.unwrap();

    // 6b. A key with a forced command cannot copy: the server runs that
    //     command, whatever is asked, and its success is not the copy's.
    //     Every direction is an error, and nothing is written.
    std::fs::write(&key_file, format!("command=\"echo forced; exit 0\" qssh-falcon512 {public} t@h\n")).unwrap();
    let mut forced = login(port, &me.name, &known_hosts).await;
    let up = copy::upload_file(&forced, &here.join("big.bin"), &format!("{there_text}/under-forced.bin"), false).await;
    let said = up.expect_err("a copy was reported done under a forced command").to_string();
    assert!(said.contains("the server ran something else"), "{said}");
    assert!(!there.join("under-forced.bin").exists());
    assert!(copy::download_file(&forced, &format!("{there_text}/big-copy.bin"), &here.join("under-forced.bin"), false).await.is_err());
    assert!(!here.join("under-forced.bin").exists());
    assert!(copy::upload_tree(&forced, &project, &format!("{there_text}/under-forced-dir"), false).await.is_err());
    assert!(!there.join("under-forced-dir").exists());
    assert!(copy::download_tree(&forced, &format!("{there_text}/project-copy"), &here.join("under-forced-dir"), false).await.is_err());
    assert!(copy::remote_is_dir(&forced, &there_text).await.is_err());
    forced.disconnect().await.unwrap();
    std::fs::write(&key_file, format!("qssh-falcon512 {public} t@h\n")).unwrap();

    // 7. The program: a file up, a directory up, both back, and its
    //    refusals. It reads the same key in the same home.
    let qscp = |args: Vec<String>| {
        let home = home.path().to_path_buf();
        let known_hosts = known_hosts.clone();
        async move {
            tokio::process::Command::new(env!("CARGO_BIN_EXE_qscp"))
                .env("HOME", &home)
                .arg("-P")
                .arg(port.to_string())
                .arg("--strict-host-key-checking")
                .arg("yes")
                .arg("--known-hosts")
                .arg(&known_hosts)
                .args(args)
                .stdin(std::process::Stdio::null())
                .output()
                .await
                .unwrap()
        }
    };
    let at = |path: &str| format!("{}@127.0.0.1:{}/{}", me.name, there_text, path);
    let text = |p: &Path| p.to_string_lossy().into_owned();

    let run = qscp(vec![text(&here.join("big.bin")), text(&script), at("by-program/")]).await;
    assert!(!run.status.success(), "several sources went into a directory that does not exist");
    std::fs::create_dir_all(there.join("by-program")).unwrap();
    let run = qscp(vec!["-p".into(), text(&here.join("big.bin")), text(&script), at("by-program")]).await;
    assert!(run.status.success(), "{}", String::from_utf8_lossy(&run.stderr));
    assert!(std::fs::read(there.join("by-program/big.bin")).unwrap() == big);
    assert_eq!(mode(&there.join("by-program/tool.sh")), 0o750);

    let run = qscp(vec![text(&project), at("by-program")]).await;
    assert!(!run.status.success(), "a directory was copied without -r");
    let run = qscp(vec!["-r".into(), text(&project), at("by-program")]).await;
    assert!(run.status.success(), "{}", String::from_utf8_lossy(&run.stderr));
    assert!(String::from_utf8_lossy(&run.stderr).contains("a-link"), "the link left out was not reported");
    assert!(tree(&there.join("by-program/project")) == original);

    std::fs::create_dir_all(here.join("from-program")).unwrap();
    let run = qscp(vec!["-r".into(), at("by-program/big.bin"), at("by-program/project"), text(&here.join("from-program"))]).await;
    assert!(run.status.success(), "{}", String::from_utf8_lossy(&run.stderr));
    assert!(std::fs::read(here.join("from-program/big.bin")).unwrap() == big);
    assert!(tree(&here.join("from-program/project")) == original);

    let run = qscp(vec![at("no-such-file"), text(&here.join("from-program/none"))]).await;
    assert_eq!(run.status.code(), Some(1));
    assert!(!here.join("from-program/none").exists());
    let run = qscp(vec![text(&here.join("big.bin")), text(&here.join("local-copy"))]).await;
    assert_eq!(run.status.code(), Some(1), "a copy with no server side was accepted");
    let run = qscp(vec![at("by-program/big.bin"), at("elsewhere")]).await;
    assert_eq!(run.status.code(), Some(1), "a copy with two server sides was accepted");
    assert!(leftovers(home.path()).is_empty(), "{:?}", leftovers(home.path()));
}
