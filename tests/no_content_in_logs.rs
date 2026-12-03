//! Nothing a user types in a shell, and nothing a shell prints, goes into a
//! log line. Until 2026-11-22 the server's shell handler logged, at INFO,
//! every chunk the client sent: `Shell handler received N bytes from client
//! for PTY: "<the keys typed>"`. A password typed at a `sudo` prompt was in
//! the system journal in clear.
//!
//! No test can watch a journal, so this one reads the two files that touch
//! a shell's bytes: in every log statement of theirs, the only thing said
//! about `data` or `buffer` is its length.

fn log_statements(source: &str) -> Vec<String> {
    let mut found = Vec::new();
    let mut rest = source;
    while let Some(start) = rest.find("log::") {
        let from = &rest[start..];
        let end = from.find(");").map(|i| i + 2).unwrap_or(from.len());
        found.push(from[..end].to_string());
        rest = &from[end..];
    }
    found
}

/// The statement with the text of its string literals removed.
fn without_string_literals(statement: &str) -> String {
    let mut out = String::new();
    let mut in_string = false;
    let mut escaped = false;
    for c in statement.chars() {
        if in_string {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_string = false;
            }
        } else if c == '"' {
            in_string = true;
        } else {
            out.push(c);
        }
    }
    out
}

#[test]
fn shell_code_logs_sizes_and_never_content() {
    let root = env!("CARGO_MANIFEST_DIR");
    let mut checked = 0;
    for file in ["src/shell_handler_thread.rs", "src/pty_thread.rs"] {
        let source = std::fs::read_to_string(format!("{root}/{file}")).unwrap();
        for statement in log_statements(&source) {
            checked += 1;
            // The words of the message itself do not count ("Failed to
            // send PTY data"): only what is passed to be printed.
            let without_lengths = without_string_literals(&statement)
                .replace("data.len()", "")
                .replace("welcome.len()", "");
            for name in ["data", "buffer", "from_utf8"] {
                let mentions = without_lengths
                    .split(|c: char| !(c.is_alphanumeric() || c == '_'))
                    .any(|word| word == name);
                assert!(
                    !mentions,
                    "{file}: a log statement uses `{name}` beyond its length:\n{statement}"
                );
            }
        }
    }
    assert!(checked > 10, "only {checked} log statements were found: the reader is broken");
}

#[test]
fn the_reader_finds_a_statement_that_prints_content() {
    let bad = r#"log::info!("got {} bytes: {:?}", data.len(), String::from_utf8_lossy(&data));"#;
    let statements = log_statements(bad);
    assert_eq!(statements.len(), 1);
    let without = without_string_literals(&statements[0]).replace("data.len()", "");
    assert!(without.split(|c: char| !(c.is_alphanumeric() || c == '_')).any(|w| w == "data"));
}

#[test]
fn a_message_that_only_says_the_word_is_not_flagged() {
    let fine = r#"log::error!("Failed to send PTY data: {}", e);"#;
    let stripped = without_string_literals(fine);
    assert!(!stripped.split(|c: char| !(c.is_alphanumeric() || c == '_')).any(|w| w == "data"));
}
