# Security policy

## Supported versions

| Version | Status |
|---|---|
| 0.8.0 and later | supported |
| 0.6.0 to 0.7.1 | not supported: connections that never log in can end the daemon, a session's terminal is inherited by other accounts' processes, and a root daemon can be led to give an account a file that is not its own. Upgrade (see [SECURITY-ADVISORY-0.8.0.md](SECURITY-ADVISORY-0.8.0.md)). |
| 0.5.0 and earlier | not supported: certificate login trusts any CA, the server is not authenticated, sessions run as the daemon. Upgrade (see [SECURITY-ADVISORY-0.6.0.md](SECURITY-ADVISORY-0.6.0.md)). |
| 0.4.1 and earlier | also: the default key exchange has no confidentiality |

Since 2026-12-11 every version before 0.8.0 is withdrawn (yanked) from
crates.io. Cargo does not select a withdrawn version for a new build. A
project whose lock file already names one can still download it; it should
move to 0.8.0.

## Reporting a vulnerability

Write to **sylvain@paraxiom.org** with a description and, if you have one, a
reproduction. Please give us a reasonable window before public disclosure; we
are a very small team and will answer as soon as we can. We publish fixes as
crates.io releases and record them in [CHANGELOG.md](CHANGELOG.md).

qssh has not had an external security audit.

## Known issues

| Date found | Affected | Issue | Fixed in |
|---|---|---|---|
| 2026-07-15 | < 0.4.2 | Default `FalconSignedShares` key exchange derives the session key from cleartext values; passive observers can reconstruct it. The client ignored the configured algorithm. (GHSA-66xq-97p6-gr6h) | 0.4.2 (PR #5, 2026-07-16) |
| 2026-10-14 | 0.4.0 to 0.5.0 | Certificate login accepted certificates from any CA; an empty principal list matched every user. | 0.6.0 |
| 2026-10-14 | ≤ 0.5.0 | The server was never authenticated: the host key was not used and known_hosts was never checked; the session ID did not cover the key exchange. | 0.6.0 (protocol 0.3) |
| 2026-10-14 | ≤ 0.5.0 | Shells, commands and SFTP ran with the daemon's identity (root in the packaged service). | 0.6.0 |
| 2026-10-14 | 0.4.2 to 0.5.0 | An on-path attacker could downgrade the key exchange to `FalconSignedShares`. | 0.6.0 |
| 2026-12-11 | ≤ 0.7.1 | Connections that never log in were kept without limit and could end qsshd with every session open on it, with no credentials. | 0.8.0 |
| 2026-12-11 | ≤ 0.7.1 | A session's terminal was inherited by the processes qsshd started for other sessions; across accounts from 0.6.0. | 0.8.0 |
| 2026-12-11 | 0.6.0 to 0.7.1 | Agent forwarding: a qsshd running as root could be led to give the account that logged in a file that is not its own. | 0.8.0 |
| 2026-12-11 | ≤ 0.7.1 | `authorized_keys` was read with no check of what the file is, who owns it or who may write it, before the client was authenticated. | 0.8.0 |
| 2026-12-11 | ≤ 0.7.1 | `qssh -P -J` sent the destination's password to every jump host. | 0.8.0 |
| 2026-12-11 | ≤ 0.7.1 | `qssh-agent`: socket in a directory another user could own; a locked agent could be locked again by whoever reached its socket. | 0.8.0 |
| 2026-12-11 | ≤ 0.7.1 | Lower severity: `qssh-keygen`, `qscp`, SFTP, web requests, `qssh-guard`, `qsshpass`, the audit log, dependency versions in the lock file (see the advisory). | 0.8.0 |
| 2026-12-11 | 0.7.0 to 0.8.0 | `qscp`, copying to a server: the name of the copy in progress could be predicted, and another user who could write the destination directory could read the file as it arrived. Earlier releases were not checked for this. | 0.8.1 |
| 2026-12-11 | ≤ 0.8.0 | `qssh-agent -s`: a name that another user's socket had taken first in a directory such as `/tmp` was given to the shell all the same. | 0.8.1 |
| 2026-12-12 | 0.8.0 | `qssh-agent`: the socket was made with the account's file mask and restricted afterwards, and the agent served whoever was connected. With `-s`, a name in `/tmp` or in a directory that others may enter, and a file mask that lets others write, another user could reach the agent. Earlier releases were not checked for this. | 0.8.1 |
| 2026-12-13 | ≤ 0.8.4 | `qsshd`: a command whose client had gone away kept running if it neither read nor wrote (such as `nc` behind a `ProxyCommand`), and the server's part of that connection with it, until ended by hand. Found by using qssh for our own git traffic. | 0.8.5 |

Sessions established under the pre-0.4.2 default should be treated as having
had no confidentiality against a passive attacker. Client authentication
(the user's signature) was not affected by that defect, but no release
before 0.6.0 authenticated the server, so sessions could also be
intercepted by an active attacker.

For the rows of 2026-12-11, "≤ 0.7.1" means 0.7.1 and the earlier releases
whose sources were searched (0.4.4 to 0.7.0): see the advisory.

## Known issues, not fixed in 0.8.1

From our reviews of 2026-10-14 and 2026-12-11. Each line was checked
against the code of 0.8.0, unless it says otherwise; 0.8.1 changes only the
agent, `qssh-add` and `qscp`, 0.8.2 only the crate behind the SPHINCS+
signatures, 0.8.3 only the version of `paraxiom-pqc`, 0.8.4 that version and the
optional `hybrid-kex` feature, and 0.8.5 ends a command whose client left. They are
not fixed in 0.8.5 either.

**Server**

- Connections that do not log in can still hold all the places of
  `--max-startups` (100 by default) and so keep new logins out for as long
  as they hold them. Under the default limit per address
  (`--max-startups-per-source`, 10) it takes ten addresses. Sessions
  already open are not affected. Clients that share one address share its
  places.
- On systems other than Linux, a session's terminal is opened and then
  closed to other processes in two steps: a process that another session
  starts between the two inherits it.
- A password attempt runs Argon2 inside the daemon's own task threads,
  before login. Password login is on unless `--no-password-auth` is given.
- `authorized_keys`: a link to another ordinary file that the account or
  root owns is followed, when the directories on both sides pass the
  check. The directories are checked by name, before the file is opened,
  and for a file inside the home no higher than the home.
- `qsshd --authorized-keys` is read and decides no login (the daemon says
  so at start), and `qsshd` does not read `/etc/qssh/qsshd.config`: its
  settings come from the command line.
- Forwards are opened by the daemon, with its own identity and not the
  account's. There is no limit per account on channels, on listeners for
  remote forwards or on commands.
- A certificate cannot be revoked: nothing fills the list of revoked
  serial numbers.
- When a login succeeds the server sends the client's login message back
  to it, the password included when one was used. It goes to the client
  that sent it, under the session's keys.
- SFTP (served only by a daemon that runs as the account itself): the
  number of open handles has no limit, and a length declared for a name or
  for data is allocated before it is compared with what the message holds.
- The audit log: its chain of hashes has no key and starts again each time
  the daemon starts, two records written at the same moment can name the
  same previous record, and each connection writes records before it has
  logged in, without bound.
- The identity key, the host key and the CA key file are read without a
  check of their permissions or owner. The password file is checked for
  write permission only. Identity key files are not encrypted.

**Client**

- `known_hosts`: a line that cannot be read is skipped with a warning. If
  it was the line that pinned a host, that host is then treated as never
  seen: asked about as a first contact, or pinned anew under `accept-new`.
- At the debug log level, more than lengths is written: by the server the
  text of commands, by the client whole messages it did not expect.

**Agent**

- No qssh login uses a key held by the agent. Before 0.8.1 `qssh-add`
  could not add a key that `qssh-keygen` wrote, so the agent held none.
- `qssh-add` checks that a private key file and the public file beside it
  hold keys of the same kind, and not that they are one pair.
- `qssh-agent -s <name>` replaces a socket of the user's own under that
  name, also when an agent still serves it: that agent keeps its keys and
  can no longer be reached.
- The lock passphrase is kept in memory as it was given and compared in
  the ordinary way; there is no limit on attempts.
- A key added through the socket is not counted against the limit of 100
  keys.
- `qssh-agent -k` removes the socket and leaves the agent running.
- The agent checks the directory of its socket, and not the directories
  above it.

**`qssh-guard`**

- The judge is shown the last 60 lines, each cut to 400 characters, while
  a log line may hold 2000: what lies beyond is never judged. When the
  judge cannot be reached, the lines of that question count as seen: they
  are judged later only if a new line arrives while they are still among
  the last 60. The fixed rules read every line and are not concerned.

**Library and code that no program uses**

- The library still exports insecure, unused constructions (`QuantumKem`,
  `QuantumCipher`, the quantum-native transport and P2P mode).
- The `qkd` feature (off by default) changes no session: no handshake uses
  a key from a key manager, and the programs say so when it is asked for.
  The key manager client it adds to the library accepts an `http://`
  address (key material would travel in the clear, and the client
  certificate would not be used), skips certificate files that are missing
  without saying so, and sets no time limit. `QSSH_ALLOW_INSECURE_TLS=1`
  turns off every check of the server's certificate.
- The vault and its signing service (`qssh-sign`, `qssh-node`): the
  "signatures" are keyed SHA3-256 MACs and the Argon2id salt is a constant.
  The service's unlock request accepts any passphrase (we did not check
  what a wrong one then gives); the memory lock is applied to a copy of the
  seal key and not to the one that is kept; the service's socket is bound
  before it is restricted. A Lamport one-time key can be copied and so
  used twice, and a chain starts again at its first key when it is set up
  again; nothing outside the vault calls that code.
- Unsalted SHA3-256 password hashes are still accepted, and replaced by an
  Argon2id hash at the next successful login.
- Compression (no connection uses it): the decoders refuse to produce more
  than 64 MiB, while a message holds at most 1 MiB.

**Hardening**

- No per-key frame limit for AES-GCM with random nonces: only the client
  rekeys, on a timer.
- From the 2026-10-14 review, not checked again for 0.8.0: ML-KEM keys are
  decoded without the FIPS 203 input checks, and session and identity keys
  are not zeroized.
- The optional `https` feature (which `qkd` turns on) does its TLS with
  rustls and the rustls-rustcrypto provider: all Rust, and a pre-release
  whose authors write that it is not for production. The default build has
  no TLS library and makes plain http requests only; the qssh protocol
  itself never used TLS.

**Dependencies** (the RustSec advisory database, read on 2026-12-11
against the lock file of 0.8.0)

- One advisory on a vulnerability stays open: `curve25519-dalek` 4.1.3
  (RUSTSEC-2026-0620, in its AVX-512 code), which comes with `libp2p` under
  the optional `libp2p-transport` feature only. Its correction is in a new
  major version, which the crates `libp2p` 0.54 brings do not accept.
- `tokio` 1.52.3 is marked unsound (RUSTSEC-2026-0386) for
  `AsyncFd::new`, which lets a program watch a descriptor it does not own.
  qssh calls it in `src/pty.rs`, a file that nothing uses. tokio 1.53.3
  adds a constructor to use in its place and marks the old one deprecated;
  qssh has not moved to it, and its lock file stays at 1.52.3.
- Crates the database marks as no longer maintained: `atty`, `bincode` 1
  (the format of qssh's messages) and `chrono` in every build; `paste`
  under `https`. Marked unsound: `atty` (RUSTSEC-2021-0145), and `lru`
  under `libp2p-transport`.
- We did not establish, for any of these, whether qssh reaches the code the
  advisory is about.

## What the 2026-12-11 review did not read

- `src/p2p`, `src/x11`, `src/multiplex`, `src/gssapi.rs`, `src/protocols`,
  `src/qkd/bb84.rs`, `src/security_tiers.rs`, `src/config.rs`,
  `src/stdio.rs`.
- `src/client.rs` apart from its message loops and the channels a server
  opens; `src/sftp_client.rs`; `src/bin/qssh-node.rs`, `qssh-sign.rs`; most
  of `src/bin/qssh.rs`.
- `src/transport/quantum_resistant.rs`, `src/transport/channel.rs`, and
  `src/session.rs` and `src/pty.rs`, which nothing calls.
- The sources of the dependencies, and the mathematics of ML-KEM and
  Falcon.
