//! What a key's line in `authorized_keys` restricts.
//!
//! A line may start with restrictions, as in OpenSSH:
//!
//! ```text
//! command="/usr/local/bin/backup",from="10.0.0.0/8",no-pty qssh-falcon512 AAAA... backup@host
//! ```
//!
//! Until 0.6.0 qsshd read them and enforced none: a restricted key had full
//! access. This module reads them into a [`Restrictions`], which the
//! handshake checks (`from`) and the server enforces for the whole session
//! (`src/server.rs`).
//!
//! The rule of the reader: **nothing is guessed.** A restriction this code
//! does not enforce refuses the whole line, so the key authorizes nobody.
//! A key is never let in with less restriction than its line asks for.
//!
//! Enforced:
//!
//! | In the line | Effect |
//! |---|---|
//! | `command="..."` | every command and every shell request runs this command instead; what was asked is in `QSSH_ORIGINAL_COMMAND` (and `SSH_ORIGINAL_COMMAND`); file transfer is refused |
//! | `from="list"` | the key is accepted only from these addresses: an address, a network (`10.0.0.0/8`), or a pattern with `*` and `?` over the address as text; `!` in front excludes |
//! | `no-pty` | no terminal: a shell request gets a shell on pipes |
//! | `no-port-forwarding` | no forwarding in either direction |
//! | `no-agent-forwarding`, `no-X11-forwarding` | as named |
//! | `restrict` | all four of the above at once |
//! | `pty`, `port-forwarding`, `agent-forwarding`, `X11-forwarding` | switch one back on after `restrict` |
//!
//! Refused (the line authorizes nobody): `environment=`, `permitopen=`,
//! `permitlisten=`, `tunnel=`, `expiry-time=`, `principals=`,
//! `cert-authority`, any name not listed above, a host name in `from=`
//! (qsshd does no reverse lookup), and anything that does not parse.

use crate::guard::Net;
use std::net::IpAddr;

/// One entry of a `from=` list.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Source {
    /// An address or a network.
    Net(Net),
    /// A pattern with `*` and `?`, matched against the address as text.
    Pattern(String),
}

/// What a session of this key may do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Restrictions {
    /// The command every request runs, when the line has `command=`.
    pub forced_command: Option<String>,
    /// `from=`: (excluded?, source). `None`: any address.
    from: Option<Vec<(bool, Source)>>,
    pub pty: bool,
    pub port_forwarding: bool,
    pub agent_forwarding: bool,
    pub x11_forwarding: bool,
}

impl Default for Restrictions {
    fn default() -> Self {
        Restrictions::none()
    }
}

impl Restrictions {
    /// No restriction: a key line with nothing in front, a certificate, a
    /// password.
    pub fn none() -> Restrictions {
        Restrictions {
            forced_command: None,
            from: None,
            pty: true,
            port_forwarding: true,
            agent_forwarding: true,
            x11_forwarding: true,
        }
    }

    /// Whether the line restricts anything at all.
    pub fn is_none(&self) -> bool {
        *self == Restrictions::none()
    }

    /// Read the restrictions field of a line (what stands before the key
    /// type). `Err`: the line must be refused, and why.
    pub fn parse(field: &str) -> Result<Restrictions, String> {
        let mut r = Restrictions::none();
        for (name, value) in split_field(field)? {
            let lower = name.to_ascii_lowercase();
            let flag = |value: &Option<String>| -> Result<(), String> {
                match value {
                    None => Ok(()),
                    Some(_) => Err(format!("{name} takes no value")),
                }
            };
            match lower.as_str() {
                "command" => {
                    let command = value.ok_or("command needs a value: command=\"...\"")?;
                    if command.trim().is_empty() {
                        return Err("command=\"\" is empty".into());
                    }
                    if r.forced_command.is_some() {
                        return Err("command is given twice".into());
                    }
                    r.forced_command = Some(command);
                }
                "from" => {
                    let list = value.ok_or("from needs a value: from=\"...\"")?;
                    if r.from.is_some() {
                        return Err("from is given twice".into());
                    }
                    r.from = Some(parse_sources(&list)?);
                }
                "restrict" => {
                    flag(&value)?;
                    r.pty = false;
                    r.port_forwarding = false;
                    r.agent_forwarding = false;
                    r.x11_forwarding = false;
                }
                "no-pty" => {
                    flag(&value)?;
                    r.pty = false;
                }
                "pty" => {
                    flag(&value)?;
                    r.pty = true;
                }
                "no-port-forwarding" => {
                    flag(&value)?;
                    r.port_forwarding = false;
                }
                "port-forwarding" => {
                    flag(&value)?;
                    r.port_forwarding = true;
                }
                "no-agent-forwarding" => {
                    flag(&value)?;
                    r.agent_forwarding = false;
                }
                "agent-forwarding" => {
                    flag(&value)?;
                    r.agent_forwarding = true;
                }
                "no-x11-forwarding" => {
                    flag(&value)?;
                    r.x11_forwarding = false;
                }
                "x11-forwarding" => {
                    flag(&value)?;
                    r.x11_forwarding = true;
                }
                _ => return Err(format!("the restriction {name:?} is not enforced by qsshd")),
            }
        }
        Ok(r)
    }

    /// Whether the line has no `from=` list.
    pub fn allows_any_source(&self) -> bool {
        self.from.is_none()
    }

    /// What a certificate permits: its `permit-pty`, `permit-port-forwarding`,
    /// `permit-agent-forwarding` and `permit-X11-forwarding` extensions,
    /// each absent one being a restriction. (Critical options, which would
    /// carry a forced command or source addresses, refuse the certificate
    /// before this is asked: src/certificate.rs.)
    pub fn of_certificate_extensions<'a>(names: impl Iterator<Item = &'a str>) -> Restrictions {
        let mut r = Restrictions {
            forced_command: None,
            from: None,
            pty: false,
            port_forwarding: false,
            agent_forwarding: false,
            x11_forwarding: false,
        };
        for name in names {
            match name {
                "permit-pty" => r.pty = true,
                "permit-port-forwarding" => r.port_forwarding = true,
                "permit-agent-forwarding" => r.agent_forwarding = true,
                "permit-X11-forwarding" => r.x11_forwarding = true,
                _ => {}
            }
        }
        r
    }

    /// Whether the key may be used from `addr`: with a `from=` list, some
    /// entry must hold the address and no excluded entry may.
    pub fn allows_source(&self, addr: IpAddr) -> bool {
        let Some(list) = &self.from else { return true };
        // An IPv4 address written the IPv6 way is that IPv4 address.
        let addr = match addr {
            IpAddr::V6(a) => a.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(addr),
            v4 => v4,
        };
        let text = addr.to_string();
        let holds = |source: &Source| match source {
            Source::Net(net) => net.contains(addr),
            Source::Pattern(pattern) => wildcard_match(pattern, &text),
        };
        let mut allowed = false;
        for (excluded, source) in list {
            if holds(source) {
                if *excluded {
                    return false;
                }
                allowed = true;
            }
        }
        allowed
    }
}

/// The entries of a `from=` value.
fn parse_sources(list: &str) -> Result<Vec<(bool, Source)>, String> {
    let mut out = Vec::new();
    for entry in list.split(',') {
        let entry = entry.trim();
        let (excluded, body) = match entry.strip_prefix('!') {
            Some(rest) => (true, rest),
            None => (false, entry),
        };
        if body.is_empty() {
            return Err("from has an empty entry".into());
        }
        let source = if let Ok(net) = Net::parse(body) {
            Source::Net(net)
        } else if body.contains(['*', '?'])
            && body.chars().all(|c| c.is_ascii_hexdigit() || matches!(c, '.' | ':' | '*' | '?'))
        {
            Source::Pattern(body.to_string())
        } else {
            return Err(format!(
                "from={body:?} is not an address, a network or an address pattern \
                 (host names are not supported: qsshd does no reverse lookup)"
            ));
        };
        out.push((excluded, source));
    }
    if out.iter().all(|(excluded, _)| *excluded) {
        return Err("from only excludes: it would let nobody in".into());
    }
    Ok(out)
}

/// `*` matches any run of characters, `?` exactly one.
fn wildcard_match(pattern: &str, text: &str) -> bool {
    let (p, t): (Vec<char>, Vec<char>) = (pattern.chars().collect(), text.chars().collect());
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star, mut mark) = (None, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ti;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Split a restrictions field into `(name, value)`: entries are separated by
/// commas, a value is `="..."` and may hold commas, spaces and `\"`.
fn split_field(field: &str) -> Result<Vec<(String, Option<String>)>, String> {
    let chars: Vec<char> = field.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    loop {
        let start = i;
        while i < chars.len() && chars[i] != ',' && chars[i] != '=' {
            i += 1;
        }
        let name: String = chars[start..i].iter().collect();
        if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return Err(format!("{name:?} is not the name of a restriction"));
        }
        let mut value = None;
        if i < chars.len() && chars[i] == '=' {
            i += 1;
            if i >= chars.len() || chars[i] != '"' {
                return Err(format!("the value of {name} must be in double quotes"));
            }
            i += 1;
            let mut text = String::new();
            loop {
                match chars.get(i) {
                    None => return Err(format!("the value of {name} has no closing quote")),
                    Some('\\') if chars.get(i + 1) == Some(&'"') => {
                        text.push('"');
                        i += 2;
                    }
                    Some('"') => {
                        i += 1;
                        break;
                    }
                    Some(c) => {
                        text.push(*c);
                        i += 1;
                    }
                }
            }
            value = Some(text);
        }
        out.push((name, value));
        match chars.get(i) {
            None => return Ok(out),
            Some(',') => i += 1,
            Some(c) => return Err(format!("unexpected {c:?} after {}", out.last().map(|e| e.0.as_str()).unwrap_or(""))),
        }
        if i >= chars.len() {
            return Err("the restrictions end with a comma".into());
        }
    }
}

/// Split a line of `authorized_keys` into its restrictions field, if it has
/// one, and the rest (key type, key, comment). The field ends at the first
/// space or tab that is not inside quotes. A line that starts with a key
/// type has none.
pub fn split_line(line: &str) -> Result<(Option<&str>, &str), String> {
    let line = line.trim();
    if ["qssh-", "ssh-", "ecdsa-", "sk-"].iter().any(|p| line.starts_with(p)) {
        return Ok((None, line));
    }
    let mut in_quotes = false;
    let mut escaped = false;
    for (at, c) in line.char_indices() {
        if in_quotes {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_quotes = false;
            }
        } else if c == '"' {
            in_quotes = true;
        } else if c == ' ' || c == '\t' {
            return Ok((Some(&line[..at]), line[at..].trim_start()));
        }
    }
    Err("the line has restrictions and no key after them".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn a_line_is_split_at_the_first_space_outside_quotes() {
        assert_eq!(split_line("qssh-falcon512 AAAA user@host").unwrap(), (None, "qssh-falcon512 AAAA user@host"));
        assert_eq!(
            split_line("no-pty qssh-falcon512 AAAA").unwrap(),
            (Some("no-pty"), "qssh-falcon512 AAAA")
        );
        // Spaces, commas and quotes inside a value do not end the field.
        let line = r#"command="echo \"a, b\" done",from="10.0.0.1, 10.0.0.2",no-pty   qssh-falcon512 AAAA c"#;
        let (field, rest) = split_line(line).unwrap();
        assert_eq!(field, Some(r#"command="echo \"a, b\" done",from="10.0.0.1, 10.0.0.2",no-pty"#));
        assert_eq!(rest, "qssh-falcon512 AAAA c");
        assert!(split_line(r#"command="never closed qssh-falcon512 AAAA"#).is_err());
        assert!(split_line("no-pty").is_err());
    }

    #[test]
    fn the_restrictions_are_read() {
        let r = Restrictions::parse(r#"command="echo \"a, b\" done",no-pty,no-port-forwarding"#).unwrap();
        assert_eq!(r.forced_command.as_deref(), Some(r#"echo "a, b" done"#));
        assert!(!r.pty && !r.port_forwarding && r.agent_forwarding && r.x11_forwarding);

        let r = Restrictions::parse("restrict").unwrap();
        assert!(!r.pty && !r.port_forwarding && !r.agent_forwarding && !r.x11_forwarding);
        assert!(r.forced_command.is_none());

        // After restrict, one thing can be switched back on; order matters.
        let r = Restrictions::parse("restrict,pty").unwrap();
        assert!(r.pty && !r.port_forwarding);
        let r = Restrictions::parse("pty,restrict").unwrap();
        assert!(!r.pty);

        // Names are read whatever their case, as OpenSSH writes X11.
        let r = Restrictions::parse("no-X11-forwarding,NO-AGENT-FORWARDING").unwrap();
        assert!(!r.x11_forwarding && !r.agent_forwarding && r.pty);

        assert!(Restrictions::none().is_none());
        assert!(!Restrictions::parse("no-pty").unwrap().is_none());
    }

    #[test]
    fn a_certificate_permits_what_its_extensions_name() {
        let all = ["permit-X11-forwarding", "permit-agent-forwarding", "permit-port-forwarding", "permit-pty", "permit-user-rc"];
        assert!(Restrictions::of_certificate_extensions(all.into_iter()).is_none());
        let r = Restrictions::of_certificate_extensions(["permit-pty", "something-else"].into_iter());
        assert!(r.pty && !r.port_forwarding && !r.agent_forwarding && !r.x11_forwarding);
        let r = Restrictions::of_certificate_extensions(std::iter::empty());
        assert!(!r.pty && !r.port_forwarding);
    }

    #[test]
    fn what_is_not_enforced_refuses_the_line() {
        for field in [
            r#"environment="PATH=/tmp""#,
            r#"permitopen="host:80""#,
            r#"permitlisten="8080""#,
            r#"tunnel="1""#,
            r#"expiry-time="20300101""#,
            r#"principals="alice""#,
            "cert-authority",
            "no-user-rc",
            "no-such-thing",
            "no-pty,no-such-thing",
            "command=/bin/date",
            r#"command="""#,
            r#"command="a",command="b""#,
            r#"no-pty="yes""#,
            "no-pty,",
            ",no-pty",
            "no pty",
            r#"from="""#,
            r#"from="backup.example.com""#,
            r#"from="10.0.0.0/33""#,
            r#"from="!10.0.0.1""#,
            r#"from="10.0.0.1",from="10.0.0.2""#,
            "",
        ] {
            assert!(Restrictions::parse(field).is_err(), "{field:?} was accepted");
        }
    }

    #[test]
    fn from_lets_in_its_addresses_and_no_others() {
        let r = Restrictions::parse(r#"from="192.168.1.0/24,10.8.0.1,!192.168.1.66""#).unwrap();
        assert!(r.allows_source(ip("192.168.1.8")));
        assert!(r.allows_source(ip("10.8.0.1")));
        assert!(!r.allows_source(ip("10.8.0.2")));
        assert!(!r.allows_source(ip("192.168.2.8")));
        // Excluded even though its network is listed.
        assert!(!r.allows_source(ip("192.168.1.66")));
        // The IPv6 way of writing an IPv4 address is that address.
        assert!(r.allows_source(ip("::ffff:192.168.1.8")));
        assert!(!r.allows_source(ip("::ffff:192.168.1.66")));
        assert!(!r.allows_source(ip("2001:db8::1")));

        let r = Restrictions::parse(r#"from="10.1.*.7,fd00::/8""#).unwrap();
        assert!(r.allows_source(ip("10.1.200.7")));
        assert!(!r.allows_source(ip("10.2.200.7")));
        assert!(!r.allows_source(ip("10.1.200.70")));
        assert!(r.allows_source(ip("fd12::9")));

        // With no from, any address.
        assert!(Restrictions::none().allows_source(ip("203.0.113.9")));
        assert!(Restrictions::parse("no-pty").unwrap().allows_source(ip("203.0.113.9")));
    }

    #[test]
    fn a_pattern_matches_the_whole_address() {
        assert!(wildcard_match("10.*", "10.0.0.1"));
        assert!(wildcard_match("10.0.0.?", "10.0.0.1"));
        assert!(!wildcard_match("10.0.0.?", "10.0.0.12"));
        assert!(!wildcard_match("10.*", "110.0.0.1"));
        assert!(wildcard_match("*", "anything"));
        assert!(!wildcard_match("10.0.0.1", "10.0.0.11"));
        assert!(wildcard_match("*.1", "10.0.0.1"));
    }
}
