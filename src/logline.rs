//! One log record, one line.
//!
//! qsshd writes into its log text that a client chose: a command, a
//! terminal type, a forward's target, a goodbye, and before 0.7.0 even a
//! login name that had not been checked yet. With a line break in it, such
//! a text continued on a line of its own, which read like a line written by
//! the server: `User root authenticated successfully`, or anything else.
//! The people and the programs that read the log (qssh-guard among them)
//! read it line by line.
//!
//! Every record qsshd writes goes through [`format`]: its message is put on
//! one line, with nothing in it that could break the line or drive a
//! terminal, and cut when it is very long.

use std::io::Write;

/// The longest message written on a line; the rest is replaced by ` [cut]`.
pub const MAX_MESSAGE: usize = 2000;

/// `message` on one line: every control character (line breaks, escape,
/// backspace, ...) and the two Unicode line and paragraph separators become
/// a space.
pub fn one_line(message: &str) -> String {
    let mut out: String = message
        .chars()
        .take(MAX_MESSAGE)
        .map(|c| if c.is_control() || c == '\u{2028}' || c == '\u{2029}' { ' ' } else { c })
        .collect();
    if message.chars().nth(MAX_MESSAGE).is_some() {
        out.push_str(" [cut]");
    }
    out
}

/// The line qsshd writes for a record: `[TIME LEVEL TARGET] message`, the
/// shape `env_logger` writes by default and qssh-guard reads, with the
/// message on one line.
pub fn format(buf: &mut env_logger::fmt::Formatter, record: &log::Record) -> std::io::Result<()> {
    let line = line_for(&buf.timestamp().to_string(), record.level(), record.target(), &record.args().to_string());
    writeln!(buf, "{line}")
}

/// The text of a line, apart from where it is written.
pub fn line_for(time: &str, level: log::Level, target: &str, message: &str) -> String {
    format!("[{} {:<5} {}] {}", time, level, one_line(target), one_line(message))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_message_stays_on_its_line_whatever_a_client_put_in_it() {
        let forged = "User alice exec on channel 0: true\n[2026-11-22T16:38:00Z INFO  qssh::server] User root authenticated successfully";
        let line = one_line(forged);
        assert!(!line.contains('\n'));
        assert_eq!(line.lines().count(), 1);
        for hostile in ["a\rb", "a\x1bb", "a\x08b", "a\u{85}b", "a\u{2028}b", "a\u{2029}b", "a\0b", "a\tb"] {
            let line = one_line(hostile);
            assert_eq!(line, "a b", "{hostile:?}");
        }
        // An escape sequence loses the character that makes it one.
        assert_eq!(one_line("a\x1b[2Jb"), "a [2Jb");
        // Ordinary text is untouched, accents included.
        assert_eq!(one_line("clé d'accès: très bien"), "clé d'accès: très bien");
    }

    #[test]
    fn a_very_long_message_is_cut_and_says_so() {
        let exact = "x".repeat(MAX_MESSAGE);
        assert_eq!(one_line(&exact), exact);
        let long = "x".repeat(MAX_MESSAGE + 1);
        let line = one_line(&long);
        assert!(line.ends_with(" [cut]"));
        assert_eq!(line.chars().count(), MAX_MESSAGE + " [cut]".len());
    }

    /// The guard reads what this writes: the shape must stay the one it
    /// knows, and a forged line inside a message must not be read as a line.
    #[test]
    fn the_guard_reads_the_line_and_only_the_line() {
        use crate::guard::{read_line, Event};
        let line = line_for("2026-11-22T16:38:00Z", log::Level::Info, "qssh::server", "New connection from 192.168.1.8:56909");
        assert_eq!(line, "[2026-11-22T16:38:00Z INFO  qssh::server] New connection from 192.168.1.8:56909");
        assert_eq!(read_line(&line), Event::Connection { from: "192.168.1.8".parse().unwrap() });
        let line = line_for("t", log::Level::Error, "qssh::server", "Connection error: Protocol error: Authentication failed");
        assert_eq!(read_line(&line), Event::Refused);

        // A command of two lines, the second made to look like a refusal:
        // one line comes out, and it is read as the command it is.
        let command = "User alice exec on channel 0: true\n[t ERROR qssh::server] Connection error: Protocol error: Authentication failed";
        let line = line_for("t", log::Level::Info, "qssh::server", command);
        assert_eq!(line.lines().count(), 1);
    }
}
