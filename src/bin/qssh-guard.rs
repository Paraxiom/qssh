//! qssh-guard: runs qsshd as its child and stops it when its log shows
//! something that should not happen.
//!
//! ```text
//! qssh-guard --config /etc/qssh/guard.conf -- /usr/bin/qsshd --listen 0.0.0.0:22222 ...
//! ```
//!
//! What it does, in order:
//!
//! 1. reads its settings (`qssh::guard::Settings`); a file that does not
//!    read is a refusal to start;
//! 2. refuses to start while a stop marker exists in its folder: a service
//!    that was stopped for a reason stays stopped until a person has looked;
//! 3. checks the server program's SHA-256 when the settings give one;
//! 4. starts the server and passes every line it writes on to its own
//!    output, unchanged, so the journal holds what it held before;
//! 5. gives each line to the fixed rules, and from time to time shows the
//!    recent lines to the judge, when one is configured;
//! 6. at a trip: kills the server, writes the marker, runs the notify
//!    program, and exits with status 86.
//!
//! It holds no key and opens no network port. It sees what qsshd logs and
//! nothing else. The rules and what the judge may and may not do are in
//! `src/guard.rs`.

use qssh::guard::{
    self, clean, judge_question, marker_text, read_line, read_verdict, trip_for,
    trip_for_unreachable, JudgeSettings, Rules, Settings, Trip, EXIT_TRIPPED, RECENT_LINES,
};
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::mpsc;

const USAGE: &str = "usage: qssh-guard --config FILE -- SERVER [ARGUMENTS]
  runs SERVER (qsshd) and stops it when its log trips a rule of FILE
  --check FILE   read the settings file, say what it holds, and exit";

fn say(text: &str) {
    eprintln!("qssh-guard: {text}");
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// The stop markers in `dir`: every entry whose name starts with `tripped`.
fn markers(dir: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            if entry.file_name().to_string_lossy().starts_with("tripped") {
                found.push(entry.path());
            }
        }
    }
    found.sort();
    found
}

/// Write the marker as a new file, never over another, mode 0600, synced.
fn write_marker(dir: &Path, text: &str) -> std::io::Result<PathBuf> {
    std::fs::create_dir_all(dir)?;
    for n in 0..100 {
        let name = if n == 0 {
            format!("tripped-{}", unix_now())
        } else {
            format!("tripped-{}-{n}", unix_now())
        };
        let path = dir.join(name);
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&path) {
            Ok(mut file) => {
                file.write_all(text.as_bytes())?;
                file.sync_all()?;
                if let Ok(d) = std::fs::File::open(dir) {
                    let _ = d.sync_all();
                }
                return Ok(path);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::other("no free marker name"))
}

fn sha256_of(path: &Path) -> std::io::Result<String> {
    let bytes = std::fs::read(path)?;
    Ok(hex::encode(Sha256::digest(&bytes)))
}

/// Ask the judge about `lines`. The answer's text, or why there is none.
async fn ask_judge(judge: &JudgeSettings, lines: &[String]) -> Result<String, String> {
    let client = qssh::http::client_builder_for(&judge.endpoint)
        .timeout(judge.timeout)
        .build()
        .map_err(|e| e.to_string())?;
    let body = serde_json::json!({
        "model": judge.model,
        "temperature": 0,
        "max_tokens": 120,
        "stream": false,
        "messages": [
            {"role": "system", "content": guard::JUDGE_INSTRUCTIONS},
            {"role": "user", "content": judge_question(lines)},
        ],
    });
    let response = client
        .post(format!("{}/v1/chat/completions", judge.endpoint))
        .json(&body)
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if !response.status().is_success() {
        return Err(format!("the judge answered status {}", response.status()));
    }
    let value: serde_json::Value = response.json().await.map_err(|e| e.to_string())?;
    value["choices"][0]["message"]["content"]
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| "the judge's answer has no text".to_string())
}

/// Stop the server: ask, wait a little, then kill.
async fn stop_child(child: &mut Child) {
    #[cfg(unix)]
    if let Some(pid) = child.id() {
        // SAFETY: kill(2) with a pid this process started and still owns.
        unsafe {
            libc::kill(pid as libc::pid_t, libc::SIGTERM);
        }
    }
    if tokio::time::timeout(Duration::from_secs(3), child.wait())
        .await
        .is_err()
    {
        let _ = child.kill().await;
    }
}

async fn trip(
    child: &mut Child,
    settings: &Settings,
    trip: Trip,
    recent: &VecDeque<String>,
) -> i32 {
    // The server first: everything after this can fail without leaving it up.
    stop_child(child).await;
    say(&format!(
        "TRIPPED, rule {}: {}. The server is stopped.",
        trip.rule,
        clean(&trip.reason)
    ));
    let recent: Vec<String> = recent.iter().cloned().collect();
    let text = marker_text(&trip, unix_now(), &recent);
    let marker = match write_marker(Path::new(&settings.latch_dir), &text) {
        Ok(path) => {
            say(&format!(
                "marker written: {}. The service stays stopped while it exists.",
                path.display()
            ));
            path.display().to_string()
        }
        Err(e) => {
            say(&format!(
                "THE MARKER COULD NOT BE WRITTEN in {}: {e}. Nothing keeps the service stopped \
                 after a restart.",
                settings.latch_dir
            ));
            String::new()
        }
    };
    if let Some((program, arguments)) = settings.notify.split_first() {
        let run = Command::new(program)
            .args(arguments)
            .env("QSSH_GUARD_RULE", trip.rule)
            .env("QSSH_GUARD_REASON", clean(&trip.reason))
            .env("QSSH_GUARD_MARKER", &marker)
            .stdin(Stdio::null())
            .status();
        match tokio::time::timeout(Duration::from_secs(30), run).await {
            Ok(Ok(status)) if status.success() => say("the notify program ran"),
            Ok(Ok(status)) => say(&format!("the notify program ended with {status}")),
            Ok(Err(e)) => say(&format!("the notify program could not be run: {e}")),
            Err(_) => say("the notify program did not end within 30 s"),
        }
    } else {
        say("no notify program is set: this log and the marker are the only notice");
    }
    EXIT_TRIPPED
}

async fn run(settings: Settings, server: Vec<String>) -> i32 {
    let latch_dir = PathBuf::from(&settings.latch_dir);
    let found = markers(&latch_dir);
    if !found.is_empty() {
        say(&format!(
            "NOT STARTING: {} stop marker(s) in {}, the first is {}. Read it, decide, remove it, \
             then start the service.",
            found.len(),
            latch_dir.display(),
            found[0].display()
        ));
        return EXIT_TRIPPED;
    }
    if let Some(expected) = &settings.server_sha256 {
        match sha256_of(Path::new(&server[0])) {
            Ok(actual) if &actual == expected => say("the server program has the expected SHA-256"),
            Ok(actual) => {
                say(&format!(
                    "NOT STARTING: {} has SHA-256 {actual}, and the settings expect {expected}",
                    server[0]
                ));
                return EXIT_TRIPPED;
            }
            Err(e) => {
                say(&format!(
                    "NOT STARTING: {} could not be read: {e}",
                    server[0]
                ));
                return EXIT_TRIPPED;
            }
        }
    }

    let mut child = match Command::new(&server[0])
        .args(&server[1..])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
    {
        Ok(child) => child,
        Err(e) => {
            say(&format!("{} could not be started: {e}", server[0]));
            return 1;
        }
    };
    say(&format!(
        "watching {} (pid {}): {} allowed source(s), {} allowed account(s), {} refusals in {} s, judge {}",
        server[0],
        child.id().unwrap_or(0),
        settings.allow_sources.len(),
        settings.allow_accounts.len(),
        settings.max_refusals,
        settings.refusal_window.as_secs(),
        settings
            .judge
            .as_ref()
            .map_or("none".to_string(), |j| format!("{} at {}", j.model, j.endpoint)),
    ));

    // Both of the server's outputs, line by line, into one queue.
    let (lines_in, mut lines) = mpsc::channel::<String>(1024);
    if let Some(out) = child.stdout.take() {
        let tx = lines_in.clone();
        tokio::spawn(async move {
            let mut reader = BufReader::new(out).lines();
            while let Ok(Some(line)) = reader.next_line().await {
                println!("{line}");
                if tx.send(line).await.is_err() {
                    break;
                }
            }
        });
    }
    if let Some(err) = child.stderr.take() {
        let tx = lines_in.clone();
        tokio::spawn(async move {
            let mut reader = BufReader::new(err).lines();
            while let Ok(Some(line)) = reader.next_line().await {
                eprintln!("{line}");
                if tx.send(line).await.is_err() {
                    break;
                }
            }
        });
    }
    drop(lines_in);

    let mut rules = Rules::new(settings.clone());
    let mut recent: VecDeque<String> = VecDeque::with_capacity(RECENT_LINES);
    let mut unseen_by_judge = 0usize;
    let judge_every = settings
        .judge
        .as_ref()
        .map_or(Duration::from_secs(3600), |j| j.every);
    let mut judge_tick = tokio::time::interval(judge_every);
    judge_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    judge_tick.tick().await; // the first tick is immediate

    #[cfg(unix)]
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .expect("a SIGTERM handler");
    #[cfg(unix)]
    let mut interrupt = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
        .expect("a SIGINT handler");

    loop {
        tokio::select! {
            line = lines.recv() => {
                let Some(line) = line else {
                    // Both outputs closed: the server is ending.
                    let status = child.wait().await;
                    let code = status.ok().and_then(|s| s.code()).unwrap_or(1);
                    say(&format!("the server ended by itself with status {code}"));
                    return code;
                };
                if recent.len() == RECENT_LINES {
                    recent.pop_front();
                }
                recent.push_back(line.clone());
                unseen_by_judge = unseen_by_judge.saturating_add(1);
                if let Some(t) = rules.observe(&read_line(&line), Instant::now()) {
                    return trip(&mut child, &settings, t, &recent).await;
                }
            }
            _ = judge_tick.tick(), if settings.judge.is_some() => {
                if unseen_by_judge == 0 {
                    continue;
                }
                let Some(judge) = settings.judge.as_ref() else { continue };
                let shown: Vec<String> = recent.iter().cloned().collect();
                unseen_by_judge = 0;
                // While the judge is being asked the server's lines are
                // still read and the fixed rules still decide. Until 0.8.0
                // nothing was read until the judge had answered or its
                // time (`JudgeTimeoutSecs`, up to ten minutes) had run
                // out: a slow judge delayed every rule by that much.
                let asking = ask_judge(judge, &shown);
                tokio::pin!(asking);
                let asked = loop {
                    tokio::select! {
                        answer = &mut asking => break answer,
                        line = lines.recv() => {
                            let Some(line) = line else {
                                let status = child.wait().await;
                                let code = status.ok().and_then(|s| s.code()).unwrap_or(1);
                                say(&format!("the server ended by itself with status {code}"));
                                return code;
                            };
                            if recent.len() == RECENT_LINES {
                                recent.pop_front();
                            }
                            recent.push_back(line.clone());
                            unseen_by_judge = unseen_by_judge.saturating_add(1);
                            if let Some(t) = rules.observe(&read_line(&line), Instant::now()) {
                                return trip(&mut child, &settings, t, &recent).await;
                            }
                        }
                        // And a request to stop is obeyed now, not when
                        // the judge has answered.
                        _ = async {
                            #[cfg(unix)]
                            tokio::select! { _ = terminate.recv() => {}, _ = interrupt.recv() => {} }
                            #[cfg(not(unix))]
                            std::future::pending::<()>().await;
                        } => {
                            say("asked to stop: stopping the server");
                            stop_child(&mut child).await;
                            return 0;
                        }
                    }
                };
                let wanted = match &asked {
                    Ok(answer) => {
                        let verdict = read_verdict(answer);
                        if let guard::Verdict::Unreadable(what) = &verdict {
                            say(&format!("the judge's answer was not a verdict: {what}"));
                        }
                        trip_for(&verdict, judge.on_failure)
                    }
                    Err(e) => {
                        say(&format!("the judge could not be asked: {}", clean(e)));
                        trip_for_unreachable(e, judge.on_failure)
                    }
                };
                if let Some(t) = wanted {
                    return trip(&mut child, &settings, t, &recent).await;
                }
            }
            _ = async {
                #[cfg(unix)]
                tokio::select! { _ = terminate.recv() => {}, _ = interrupt.recv() => {} }
                #[cfg(not(unix))]
                std::future::pending::<()>().await;
            } => {
                say("asked to stop: stopping the server");
                stop_child(&mut child).await;
                return 0;
            }
        }
    }
}

#[tokio::main]
async fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let fail = |text: &str| -> ! {
        eprintln!("qssh-guard: {text}\n{USAGE}");
        std::process::exit(2)
    };
    let read = |path: &str| -> Settings {
        let text = std::fs::read_to_string(path)
            .unwrap_or_else(|e| fail(&format!("{path} could not be read: {e}")));
        Settings::parse(&text).unwrap_or_else(|e| fail(&format!("{path}: {e}")))
    };
    match arguments.first().map(String::as_str) {
        Some("--check") if arguments.len() == 2 => {
            let s = read(&arguments[1]);
            println!("{s:#?}");
        }
        Some("--config") if arguments.len() >= 4 && arguments[2] == "--" => {
            let settings = read(&arguments[1]);
            let code = run(settings, arguments[3..].to_vec()).await;
            std::process::exit(code);
        }
        Some("--version") | Some("-V") => println!("qssh-guard {}", env!("CARGO_PKG_VERSION")),
        _ => fail("unrecognized arguments"),
    }
}
