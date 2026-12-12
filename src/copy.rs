//! File copy over the command path (protocol 0.4).
//!
//! `qscp` used the SFTP subsystem, which a root qsshd refuses to every
//! account but root (it runs inside the server, as the server). The command
//! path runs as the account, carries bytes both ways and has no limit, so a
//! file is copied by running `cat` on the other side:
//!
//! - **to the server**: the file is streamed into a temporary file next to
//!   its destination; the server counts what arrived and moves the file
//!   into place only when the count is the size announced. A copy cut short
//!   leaves no file behind and never replaces the old one.
//! - **from the server**: the file is streamed into a temporary file next
//!   to its destination and moved into place when the command reports
//!   success. A lost connection is an error, never a short file.
//!
//! Nothing is held in memory but one chunk. Names are handed to the remote
//! shell single-quoted; the script itself runs under `/bin/sh`, whatever
//! the account's shell is. Names received from the server (a directory
//! listing) are checked before they are used as local paths: none may
//! climb out of the destination.
//!
//! A key with a forced command cannot copy files this way: its command runs
//! instead (src/restrictions.rs).

use crate::{QsshClient, QsshError, Result};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::AsyncReadExt;

/// What a copy did.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Copied {
    pub files: u64,
    pub bytes: u64,
    /// What was left out, and why (a link, a socket, ...).
    pub skipped: Vec<String>,
}

/// `text` as one word for a POSIX shell.
pub fn shell_quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', "'\\''"))
}

/// A remote path as a shell word. `~` and `~/...` are the account's home;
/// an empty path too. Everything else is taken as written (a relative path
/// is relative to the home, where commands start).
pub fn remote_path_word(path: &str) -> String {
    if path.is_empty() || path == "~" {
        "\"$HOME\"".to_string()
    } else if let Some(rest) = path.strip_prefix("~/") {
        if rest.is_empty() {
            "\"$HOME\"".to_string()
        } else {
            format!("\"$HOME\"/{}", shell_quote(rest))
        }
    } else if path.starts_with('-') {
        // Never an option of the command it is handed to.
        shell_quote(&format!("./{path}"))
    } else {
        shell_quote(path)
    }
}

/// Run `script` under `/bin/sh` on the other side, whatever the account's
/// shell is.
fn under_sh(script: &str) -> String {
    format!("exec /bin/sh -c {}", shell_quote(script))
}

/// A word the server's side must say back to prove that the script it was
/// sent is what ran. A status of 0 does not prove it: under a key with a
/// forced command the server runs that command instead, and its status is
/// what comes back. (Found on a real server on 2026-11-22: a copy with such
/// a key was reported as done, and nothing had been copied.)
fn proof_word() -> String {
    format!("qscp-done-{:032x}", rand::random::<u128>())
}

/// `script`, followed by the proof word when all of it succeeded.
fn with_proof(script: &str, word: &str) -> String {
    format!("qscp_run() {{\n{script}\n}}\nqscp_run && echo {word}\n")
}

/// What a script printed before its proof word. `None`: the word is not
/// there, so the script is not what ran, or it did not reach its end.
fn proven<'a>(out: &'a [u8], word: &str) -> Option<&'a [u8]> {
    out.strip_suffix(b"\n")?.strip_suffix(word.as_bytes())
}

fn not_what_ran(what: &str) -> QsshError {
    QsshError::Protocol(format!(
        "{what}: the server ran something else than what was asked \
         (a key with a forced command cannot copy files)"
    ))
}

/// Run a script that needs no input; its output on success, its error
/// output (or its status) as the error.
async fn run(client: &QsshClient, script: &str, what: &str) -> Result<Vec<u8>> {
    let word = proof_word();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let status = client
        .exec_stream(&under_sh(&with_proof(script, &word)), None, &mut out, &mut err)
        .await?;
    if status != 0 {
        return Err(remote_error(what, status, &err));
    }
    match proven(&out, &word) {
        Some(said) => Ok(said.to_vec()),
        None => Err(not_what_ran(what)),
    }
}

fn remote_error(what: &str, status: u32, err: &[u8]) -> QsshError {
    let said = String::from_utf8_lossy(err);
    let said = said.trim();
    QsshError::Protocol(if said.is_empty() {
        format!("{what}: the server's command ended with status {status}")
    } else {
        format!("{what}: {said}")
    })
}

fn file_name_of(path: &Path) -> Result<String> {
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .ok_or_else(|| QsshError::Config(format!("{} has no file name", path.display())))
}

#[cfg(unix)]
fn mode_of(metadata: &std::fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    metadata.permissions().mode() & 0o7777
}

fn mtime_of(metadata: &std::fs::Metadata) -> u64 {
    metadata
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// `CCYYMMDDhhmm.SS` in UTC, the form POSIX `touch -t` reads.
fn touch_stamp(epoch_seconds: u64) -> String {
    use chrono::TimeZone;
    chrono::Utc
        .timestamp_opt(epoch_seconds as i64, 0)
        .single()
        .map(|t| t.format("%Y%m%d%H%M.%S").to_string())
        .unwrap_or_else(|| "197001010000.00".to_string())
}

/// Exact permissions and modification time for a copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Attributes {
    pub mode: u32,
    /// Seconds since the epoch.
    pub mtime: u64,
}

/// Copy one local file to the server. `remote`: the file to write, or a
/// directory to write it into under its own name. `preserve`: give the copy
/// the file's permissions and modification time; without it, the copy is
/// executable when the file is and otherwise gets the account's defaults.
/// Returns the number of bytes copied.
pub async fn upload_file(client: &QsshClient, local: &Path, remote: &str, preserve: bool) -> Result<u64> {
    let metadata = tokio::fs::metadata(local).await?;
    if !metadata.is_file() {
        return Err(QsshError::Config(format!("{} is not a regular file", local.display())));
    }
    let size = metadata.len();
    let mode = mode_of(&metadata);
    let name = file_name_of(local)?;
    let exact = preserve.then(|| Attributes { mode, mtime: mtime_of(&metadata) });
    let mut file = tokio::fs::File::open(local).await?;
    upload_as(client, &mut file, size, &name, remote, exact, mode & 0o111 != 0, Some(mode))
        .await
        .map_err(|e| QsshError::Protocol(format!("{}: {e}", local.display())))
}

/// Copy `size` bytes read from `input` to the server, as the file `remote`
/// or, when `remote` is a directory, as `name` inside it. `exact`: the
/// permissions and time to give the copy; without it, `executable` says
/// whether to make it executable.
///
/// The server moves the copy into place only when exactly `size` bytes
/// arrived. Short of that (the input ended early, the connection was cut)
/// it is an error, the partial copy is removed, and a file that was there
/// before is untouched.
pub async fn upload_stream(
    client: &QsshClient,
    input: &mut (dyn tokio::io::AsyncRead + Unpin + Send),
    size: u64,
    name: &str,
    remote: &str,
    exact: Option<Attributes>,
    executable: bool,
) -> Result<u64> {
    upload_as(client, input, size, name, remote, exact, executable, None).await
}

/// `upload_stream`, with the permissions of the file that is copied when
/// there is one (`mode`). Without `exact` the copy then gets those
/// permissions less the account's file mask on the server, as `scp` gives.
/// Until 0.8.0 it got the account's defaults whatever the file's were: a
/// file that was its owner's alone arrived readable by everyone.
///
/// While it arrives the copy is its owner's alone, under a name that nobody
/// can know before the file is there: sixteen hexadecimal digits that the
/// server's shell draws from `/dev/urandom`, and that appear in no command
/// line. The shell makes the file or fails (`set -C`).
///
/// In 0.8.0 the name ended in the shell's process number, which can be
/// predicted, and `set -C` refuses a file that is already there but not a
/// FIFO: another user of the server who could write the destination
/// directory (`/tmp`) could make FIFOs under the coming names and read the
/// file as it arrived.
#[allow(clippy::too_many_arguments)]
async fn upload_as(
    client: &QsshClient,
    input: &mut (dyn tokio::io::AsyncRead + Unpin + Send),
    size: u64,
    name: &str,
    remote: &str,
    exact: Option<Attributes>,
    executable: bool,
    mode: Option<u32>,
) -> Result<u64> {
    // `$m` is the account's file mask, read by the script below.
    let masked = |mode: u32| {
        format!("chmod \"$(printf '%o' $(( 0{:o} & ~0$m & 0777 )))\" \"$t\" || exit 1\n", mode & 0o777)
    };
    let finish = match (exact, mode) {
        (Some(attributes), _) => format!(
            "chmod {:o} \"$t\" || exit 1\nTZ=UTC touch -t {} \"$t\" || exit 1\n",
            attributes.mode & 0o777,
            touch_stamp(attributes.mtime)
        ),
        (None, Some(mode)) => masked(mode),
        // No file to take them from: the account's defaults.
        (None, None) => masked(if executable { 0o777 } else { 0o666 }),
    };
    // The count is the proof that the whole file arrived: a connection cut
    // in the middle ends `cat` like the end of the file does.
    let script = format!(
        "d={dest}\nif [ -d \"$d\" ]; then d=\"$d\"/{name}; fi\n\
         r=$(od -A n -N 8 -t x1 /dev/urandom | tr -dc 0-9a-f)\n\
         if [ \"${{#r}}\" -ne 16 ]; then echo \"no random name for the copy in progress\" >&2; exit 1; fi\n\
         t=\"$d.qscp-part.$r\"\n\
         made=\ntrap 'if [ -n \"$made\" ]; then rm -f \"$t\"; fi' EXIT\n\
         m=$(umask) || exit 1\numask 077\nset -C\n\
         {{ made=1; cat; }} > \"$t\" || exit 1\n\
         set +C\numask \"$m\"\n\
         n=$(wc -c < \"$t\") || exit 1\n\
         n=$((n))\n\
         if [ \"$n\" -ne {size} ]; then echo \"incomplete: $n of {size} bytes arrived\" >&2; exit 1; fi\n\
         {finish}mv -f \"$t\" \"$d\"\n",
        dest = remote_path_word(remote),
        name = shell_quote(name),
    );

    let word = proof_word();
    let mut input = input.take(size);
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let status = client
        .exec_stream(&under_sh(&with_proof(&script, &word)), Some(&mut input), &mut out, &mut err)
        .await?;
    if status != 0 {
        return Err(remote_error("copying to the server", status, &err));
    }
    if proven(&out, &word).is_none() {
        return Err(not_what_ran("copying to the server"));
    }
    Ok(size)
}

/// Permissions and modification time of a file on the server.
async fn remote_stat(client: &QsshClient, remote_word: &str) -> Result<(u32, u64)> {
    // GNU `stat -c`, then the BSD form.
    let script = format!(
        "f={remote_word}\n[ -f \"$f\" ] || {{ echo \"$f: not a regular file\" >&2; exit 2; }}\n\
         stat -c '%a %Y' \"$f\" 2>/dev/null || stat -f '%Lp %m' \"$f\"\n"
    );
    let out = run(client, &script, "reading the file's attributes").await?;
    let text = String::from_utf8_lossy(&out);
    let mut words = text.split_whitespace();
    let mode = words.next().and_then(|m| u32::from_str_radix(m, 8).ok());
    // A time before 1970 comes as a negative number. It is taken as 1970,
    // which is also what a file that old is sent with; read as a number
    // without a sign it was "not understood", and the file could not be
    // received at all.
    let mtime = words.next().and_then(|t| t.parse::<i64>().ok()).map(|t| t.max(0) as u64);
    match (mode, mtime) {
        (Some(mode), Some(mtime)) => Ok((mode & 0o7777, mtime)),
        _ => Err(QsshError::Protocol(format!("the server's answer about the file was not understood: {text:?}"))),
    }
}

/// Copy one file from the server. `local`: the file to write, or a
/// directory to write it into under its own name. Returns the number of
/// bytes copied.
pub async fn download_file(client: &QsshClient, remote: &str, local: &Path, preserve: bool) -> Result<u64> {
    let word = remote_path_word(remote);
    download_word(client, &word, remote, local, preserve).await
}

async fn download_word(client: &QsshClient, word: &str, shown: &str, local: &Path, preserve: bool) -> Result<u64> {
    let (mode, mtime) = remote_stat(client, word).await?;
    // Asked before anything is copied, not when the whole file has come.
    let when = if preserve { Some(time_from_server(mtime)?) } else { None };

    let dest = if local.is_dir() {
        let name = Path::new(shown.trim_end_matches('/'))
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .ok_or_else(|| QsshError::Config(format!("{shown} has no file name")))?;
        local.join(name)
    } else {
        local.to_path_buf()
    };
    let part = {
        let mut name = dest.file_name().map(|n| n.to_os_string()).unwrap_or_default();
        name.push(format!(".qscp-part.{}.{:016x}", std::process::id(), rand::random::<u64>()));
        dest.with_file_name(name)
    };

    let result = async {
        // A new file under a name nobody could know, never a file or a link
        // that is already there, and with the permissions of the file on
        // the server (less the file mask, as `scp` gives) from the moment it
        // exists. Until 0.8.0 the name was predictable, a link of that name
        // was followed, and the copy of a file that was its owner's alone
        // was readable by everyone.
        let mut options = tokio::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        options.mode(mode & 0o777);
        let mut file = options.open(&part).await?;
        let mut err = Vec::new();
        let status = client
            .exec_stream(&under_sh(&format!("exec cat < {word}")), None, &mut file, &mut err)
            .await?;
        if status != 0 {
            return Err(remote_error(&format!("copying {shown} from the server"), status, &err));
        }
        use tokio::io::AsyncWriteExt;
        file.flush().await?;
        file.sync_all().await?;
        let bytes = file.metadata().await?.len();
        drop(file);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let current = tokio::fs::metadata(&part).await?.permissions().mode() & 0o777;
            let wanted = if preserve {
                mode & 0o777
            } else if mode & 0o111 != 0 {
                // Executable where it is readable, as the account's
                // defaults would have made an executable.
                current | ((current & 0o444) >> 2)
            } else {
                current
            };
            if wanted != current {
                tokio::fs::set_permissions(&part, std::fs::Permissions::from_mode(wanted)).await?;
            }
        }
        if let Some(when) = when {
            let part_for_time = part.clone();
            tokio::task::spawn_blocking(move || -> std::io::Result<()> {
                std::fs::File::options().write(true).open(&part_for_time)?.set_modified(when)
            })
            .await
            .map_err(|e| QsshError::Io(std::io::Error::other(e)))??;
        }
        tokio::fs::rename(&part, &dest).await?;
        Ok(bytes)
    }
    .await;
    if result.is_err() {
        let _ = tokio::fs::remove_file(&part).await;
    }
    result
}

/// Copy a local directory, with everything in it, to the server. As with
/// `cp -r`: when `remote` is an existing directory the copy goes inside it
/// under the directory's own name, otherwise `remote` is the copy. Links
/// are not followed and are reported in `skipped`, like anything that is
/// neither a file nor a directory.
pub async fn upload_tree(client: &QsshClient, local: &Path, remote: &str, preserve: bool) -> Result<Copied> {
    if !tokio::fs::metadata(local).await?.is_dir() {
        return Err(QsshError::Config(format!("{} is not a directory", local.display())));
    }
    let name = file_name_of(&tokio::fs::canonicalize(local).await?)?;
    let script = format!(
        "d={dest}\nif [ -d \"$d\" ]; then d=\"$d\"/{name}; fi\nmkdir -p \"$d\" || exit 1\ncd \"$d\" && pwd\n",
        dest = remote_path_word(remote),
        name = shell_quote(&name),
    );
    let out = run(client, &script, "creating the directory on the server").await?;
    let root = String::from_utf8_lossy(&out).trim_end_matches('\n').to_string();
    if !root.starts_with('/') {
        return Err(QsshError::Protocol(format!("the server did not say where the copy goes: {root:?}")));
    }

    let mut copied = Copied::default();
    // (local directory, the same directory on the server)
    let mut pending = vec![(local.to_path_buf(), root)];
    while let Some((dir, remote_dir)) = pending.pop() {
        let mut entries = tokio::fs::read_dir(&dir).await?;
        let mut subdirs = Vec::new();
        while let Some(entry) = entries.next_entry().await? {
            let path = entry.path();
            let kind = entry.file_type().await?;
            let remote_entry = format!("{}/{}", remote_dir, entry.file_name().to_string_lossy());
            if kind.is_file() {
                copied.bytes += upload_file(client, &path, &remote_entry, preserve).await?;
                copied.files += 1;
            } else if kind.is_dir() {
                subdirs.push((path, remote_entry));
            } else {
                copied.skipped.push(format!("{}: not a file or a directory (a link is not followed)", path.display()));
            }
        }
        if !subdirs.is_empty() {
            let words: Vec<String> = subdirs.iter().map(|(_, remote)| shell_quote(remote)).collect();
            run(client, &format!("mkdir -p {}", words.join(" ")), "creating directories on the server").await?;
            pending.extend(subdirs);
        }
    }
    Ok(copied)
}

/// A name the server sent, as a path under a local directory: relative,
/// and made only of ordinary names. `None`: the name would write somewhere
/// else, and is refused.
pub fn listed_name_is_safe(name: &str) -> Option<PathBuf> {
    let name = name.strip_prefix("./").unwrap_or(name);
    if name.is_empty() || name == "." {
        return Some(PathBuf::new());
    }
    let path = Path::new(name);
    let mut clean = PathBuf::new();
    for part in path.components() {
        match part {
            Component::Normal(word) => clean.push(word),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    Some(clean)
}

async fn remote_list(client: &QsshClient, dir_word: &str, kind: char) -> Result<Vec<String>> {
    let out = run(
        client,
        &format!("cd {dir_word} || exit 1\nfind . -type {kind} -print0\n"),
        "listing the directory on the server",
    )
    .await?;
    Ok(out
        .split(|b| *b == 0)
        .filter(|name| !name.is_empty())
        .map(|name| String::from_utf8_lossy(name).into_owned())
        .collect())
}

/// Copy a directory of the server, with everything in it. As with `cp -r`:
/// when `local` is an existing directory the copy goes inside it under the
/// directory's own name, otherwise `local` is the copy. Only files and
/// directories are copied; the count of anything else is in `skipped`.
pub async fn download_tree(client: &QsshClient, remote: &str, local: &Path, preserve: bool) -> Result<Copied> {
    let word = remote_path_word(remote);
    let out = run(
        client,
        &format!("cd {word} || exit 1\npwd\nfind . ! -type f ! -type d | wc -l\n"),
        "reading the directory on the server",
    )
    .await?;
    let text = String::from_utf8_lossy(&out);
    let mut lines = text.lines();
    let root = lines.next().unwrap_or("").to_string();
    let others: u64 = lines.next().and_then(|n| n.trim().parse().ok()).unwrap_or(0);
    if !root.starts_with('/') {
        return Err(QsshError::Protocol(format!("the server did not say which directory this is: {root:?}")));
    }
    let root_word = shell_quote(&root);

    let dest = if local.is_dir() {
        let name = Path::new(&root)
            .file_name()
            .ok_or_else(|| QsshError::Config("the root directory needs a destination name".into()))?;
        local.join(name)
    } else {
        local.to_path_buf()
    };

    let refuse = |name: &str| {
        QsshError::Protocol(format!(
            "the server listed {name:?}, which is not inside the directory asked for: nothing more is copied"
        ))
    };
    let mut copied = Copied::default();
    if others > 0 {
        copied.skipped.push(format!("{others} entries that are neither files nor directories (links are not followed)"));
    }
    tokio::fs::create_dir_all(&dest).await?;
    for name in remote_list(client, &root_word, 'd').await? {
        let relative = listed_name_is_safe(&name).ok_or_else(|| refuse(&name))?;
        tokio::fs::create_dir_all(dest.join(relative)).await?;
    }
    for name in remote_list(client, &root_word, 'f').await? {
        let relative = listed_name_is_safe(&name).ok_or_else(|| refuse(&name))?;
        if relative.as_os_str().is_empty() {
            return Err(refuse(&name));
        }
        let remote_file = format!("{}/{}", root, relative.to_string_lossy());
        let target = dest.join(&relative);
        copied.bytes += download_word(client, &shell_quote(&remote_file), &remote_file, &target, preserve).await?;
        copied.files += 1;
    }
    Ok(copied)
}

/// Whether `remote` is a directory on the server.
pub async fn remote_is_dir(client: &QsshClient, remote: &str) -> Result<bool> {
    let out = run(
        client,
        &format!("if [ -d {} ]; then echo dir; else echo other; fi\n", remote_path_word(remote)),
        "looking at the path on the server",
    )
    .await?;
    Ok(out.starts_with(b"dir"))
}

/// `[user@]host:path` → (user, host, path). `None`: a local path. As with
/// scp, a name is remote when a colon comes before any slash; write
/// `./a:b` for a local file with a colon in its name.
pub fn parse_remote_spec(spec: &str) -> Option<(Option<String>, String, String)> {
    let colon = spec.find(':')?;
    if colon == 0 || spec[..colon].contains('/') {
        return None;
    }
    let (target, path) = (&spec[..colon], &spec[colon + 1..]);
    let (user, host) = match target.rsplit_once('@') {
        Some((user, host)) => (Some(user.to_string()), host.to_string()),
        None => (None, target.to_string()),
    };
    if host.is_empty() || user.as_deref() == Some("") {
        return None;
    }
    Some((user, host, path.to_string()))
}

/// Seconds since the epoch of a time, for the tests and the program.
pub fn epoch_seconds(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// The time a server gave for a file, as seconds since 1970. The number
/// is the server's: one that no clock can hold is refused. (Until 0.8.0 it
/// was added to 1970 as it came, and `qscp -p` ended with a panic, leaving
/// its unfinished file behind.)
fn time_from_server(seconds: u64) -> Result<std::time::SystemTime> {
    UNIX_EPOCH
        .checked_add(Duration::from_secs(seconds))
        .ok_or_else(|| QsshError::Protocol(format!("the server gave a time no clock holds ({seconds})")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_time_no_clock_holds_is_refused_and_does_not_panic() {
        assert_eq!(time_from_server(86_400).unwrap(), UNIX_EPOCH + Duration::from_secs(86_400));
        assert!(time_from_server(u64::MAX).is_err());
    }

    #[test]
    fn a_name_is_one_shell_word_whatever_it_holds() {
        assert_eq!(shell_quote("plain"), "'plain'");
        assert_eq!(shell_quote("two words; rm -rf /"), "'two words; rm -rf /'");
        assert_eq!(shell_quote("it's"), "'it'\\''s'");
        assert_eq!(shell_quote("$(id) `id`"), "'$(id) `id`'");
        assert_eq!(shell_quote(""), "''");
    }

    #[test]
    fn a_remote_path_keeps_the_home_and_is_never_an_option() {
        assert_eq!(remote_path_word(""), "\"$HOME\"");
        assert_eq!(remote_path_word("~"), "\"$HOME\"");
        assert_eq!(remote_path_word("~/"), "\"$HOME\"");
        assert_eq!(remote_path_word("~/a b"), "\"$HOME\"/'a b'");
        assert_eq!(remote_path_word("/tmp/x"), "'/tmp/x'");
        assert_eq!(remote_path_word("notes.txt"), "'notes.txt'");
        assert_eq!(remote_path_word("-rf"), "'./-rf'");
        // Another account's home is not expanded: the name is taken as written.
        assert_eq!(remote_path_word("~root/x"), "'~root/x'");
    }

    #[test]
    fn a_listed_name_cannot_leave_the_destination() {
        assert_eq!(listed_name_is_safe("./a/b.txt"), Some(PathBuf::from("a/b.txt")));
        assert_eq!(listed_name_is_safe("a"), Some(PathBuf::from("a")));
        assert_eq!(listed_name_is_safe("."), Some(PathBuf::new()));
        assert_eq!(listed_name_is_safe("./"), Some(PathBuf::new()));
        for bad in ["../x", "./../x", "a/../../x", "/etc/passwd", "./a/../../../x", ".."] {
            assert_eq!(listed_name_is_safe(bad), None, "{bad:?} was accepted");
        }
    }

    #[test]
    fn a_remote_name_has_a_colon_before_any_slash() {
        assert_eq!(
            parse_remote_spec("alice@host:/tmp/x"),
            Some((Some("alice".into()), "host".into(), "/tmp/x".into()))
        );
        assert_eq!(parse_remote_spec("host:"), Some((None, "host".into(), "".into())));
        assert_eq!(parse_remote_spec("host:a:b"), Some((None, "host".into(), "a:b".into())));
        assert_eq!(parse_remote_spec("./a:b"), None);
        assert_eq!(parse_remote_spec("/tmp/a:b"), None);
        assert_eq!(parse_remote_spec("plain"), None);
        assert_eq!(parse_remote_spec(":x"), None);
        assert_eq!(parse_remote_spec("@host:x"), None);
    }

    #[test]
    fn a_script_is_proven_by_its_word_at_the_end_and_nothing_else() {
        let word = proof_word();
        assert_ne!(word, proof_word());
        assert_eq!(proven(format!("{word}\n").as_bytes(), &word), Some(&b""[..]));
        assert_eq!(proven(format!("644 1700000000\n{word}\n").as_bytes(), &word), Some(&b"644 1700000000\n"[..]));
        // What a forced command prints is not the word, whatever its status.
        assert_eq!(proven(b"", &word), None);
        assert_eq!(proven(b"forced-command-ran\n", &word), None);
        assert_eq!(proven(format!("{word}\nmore\n").as_bytes(), &word), None);
        assert_eq!(proven(word.as_bytes(), &word), None);
        // The script is the body of a function: its failure, or an exit in
        // it, leaves the word unsaid.
        let script = with_proof("false", &word);
        assert!(script.contains("qscp_run && echo "));
    }

    #[test]
    fn the_time_handed_to_touch_is_utc() {
        assert_eq!(touch_stamp(0), "197001010000.00");
        assert_eq!(touch_stamp(1_795_000_000), "202611181106.40");
    }
}
