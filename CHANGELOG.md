# Changelog
## 0.8.5 (2026-12-13): a command does not outlive its client

Same protocol (0.5), same key files.

- `qsshd`: a command (`qssh host command`, or the shell without a terminal) whose
  client went away kept running if it neither read nor wrote, waiting on something
  else, and the server's part of that connection with it. Found by using qssh as
  git's way to our own Forgejo: `ProxyCommand qssh host nc 127.0.0.1 2222` left
  `nc` running on the server after five of six sessions, for as long as forty
  minutes until it was ended by hand. Now each command runs in its own process
  group; when its connection ends the command is given five seconds to end by
  itself (its input has ended and its output is cut off, which ends most
  commands), then its process group gets SIGHUP, as a terminal's hangup would
  send, and SIGKILL two seconds later. A test starts a command that waits with a
  child of its own, leaves, and checks that both are gone; it fails on 0.8.4.
  A command that ends by itself once its output is cut off still does so, with
  its own exit (the test of 0.7.0 for that case passes unchanged).
## 0.8.4 (2026-12-13): `paraxiom-pqc` 0.3.4, `x25519-dalek` 3

Same protocol (0.5), same key files. Nothing changes in a default build except
the library's version.

- `paraxiom-pqc` 0.3.3 to 0.3.4. The correction of 0.3.4 is in ML-DSA, which qssh
  does not use (it takes the library's ML-KEM only).
- The optional `hybrid-kex` feature (X25519 with ML-KEM-768, off by default) did
  not compile since at least 0.8.1: the ML-KEM key pair inside the hybrid key pair
  no longer offered `Zeroize`. That key clears itself when dropped; the hybrid
  key pair now skips it when it clears its own fields. The feature builds again
  and its tests pass, with a new one: the X25519 test vector of RFC 7748,
  section 6.1.
- That feature moves from `x25519-dalek` 2 to 3, so from `curve25519-dalek`
  4.1.3 to 5.1.0. RUSTSEC-2026-0620 concerns 4.1.3 built with a nightly compiler
  on a processor with AVX-512, and not X25519. `cargo audit` still lists 4.1.3,
  which the optional `libp2p-transport` feature brings through `libp2p`.

## 0.8.3 (2026-12-12): `paraxiom-pqc` 0.3.3

qssh takes ML-KEM from `paraxiom-pqc` 0.3.3 instead of 0.2.1. The 0.2 line is no
longer supported by its authors. Same protocol (0.5), same key files.

qssh uses only the library's ML-KEM. The functions it calls are unchanged in
0.3.3 (which adds one), and the corrections of 0.3.3 are in parts qssh does
not use. This release keeps
qssh on a supported version; it fixes nothing in qssh.

## 0.8.2 (2026-12-12): `slh-dsa` 0.2.0

The crate behind qssh's SPHINCS+ keys and signatures (SLH-DSA-SHA2-128s)
moves from `slh-dsa` 0.0.3 to 0.2.0, the current release, and `signature`
from 2 to 3. Same protocol (0.5), same key files, same signatures.

- **Checked against NIST's vectors.** `tests/slh_dsa_nist_vectors.rs` runs a
  subset of NIST's known-answer vectors for this parameter set: key
  generation, signing and verification. Which cases were kept, and from
  which files, is in `tests/vectors/slh-dsa-sha2-128s/README.md`. They pass
  with 0.0.3 as well. Passing vectors shows that the answers match on those
  cases; it is not a validation or a certification.
- **0.8.1 and 0.8.2 accept each other's keys and signatures.** Tried with the
  two libraries in one program: a signature made by one is verified by the
  other, and refused when the message, the key or one bit of it changes; key
  bytes written by one are loaded by the other. The same key on the same
  message gives the same signature bytes in both.
- **Faster.** On one ARM Mac, optimized build: a key in about 13 ms where it
  took 110, a signature in about 94 ms where it took 839, a verification in
  about 0.1 ms where it took 0.86.
- **New public function** `qssh::crypto::new_sphincs_key`, which qssh's own
  code now uses to make a SPHINCS+ key.

Tested: the whole suite on macOS and on Linux. Not tested: the programs of
0.8.1 against a 0.8.2 server and the reverse; a certificate signed by one
version and validated by the other.

## 0.8.1 (2026-12-12): three things that 0.8.0 left

A review of 0.8.0's own fixes, which ended after 0.8.0 was out, found two
limits in them and one program that did not work. Same protocol (0.5).

- **`qssh-add` can add a key that `qssh-keygen` wrote.** In 0.8.0 and
  before it could not: a Falcon key was "Unknown key type" and a SPHINCS+
  key "Failed to decode private key", so the agent held no key. The kind
  of key is now read from the public file, and the public file of `my.key`
  is looked for as `my.key.pub`, where `qssh-keygen` writes it, and no
  longer as `my.pub`. Two files of different kinds are refused; that a
  private key belongs to the public key beside it is not checked. What
  has not changed: no qssh login uses a key held by the agent. The agent
  signs for whoever asks on its socket, and is forwarded with `-A`.
- **`qscp`, copying to a server: the copy in progress has a name that
  nobody can know beforehand.** The server's shell draws it from
  `/dev/urandom` (it uses `od` and `tr` for that). In 0.8.0 the name ended
  in the shell's process number, which can be predicted: another user of
  the server who could write the destination directory (`/tmp`, a shared
  directory) could read the file as it arrived. Copies from a server were
  not concerned. The correction is in `qscp` itself: a copy sent by a 0.8.0
  `qscp` keeps the old kind of name, whatever the server's version.
- **`qssh-agent` binds its socket before it prints its name**, and hands
  it to the agent it leaves running. In 0.8.0 only the socket's directory
  was settled first: with `-s` and a name directly in `/tmp` that another
  user had taken, the shell was given that name all the same, and the
  agent left running failed with nowhere to say so. The program now fails
  and prints nothing. A file under the name given with `-s` is left alone
  unless it is a socket of the user's own (0.8.0 removed whatever was
  there). The process number printed is the agent's, once.
- **`qssh-add` and agent forwarding send nothing to a socket that another
  account serves.** The process at the other end must be the user's own or
  root's (a qsshd that runs as root serves a forwarded agent as root). Root
  is refused like anyone else when another account serves the socket.

- **The agent's socket is its owner's alone from the moment it is made,
  and the agent serves only its own user and root.** The socket was made
  with the account's file mask and restricted afterwards: with `-s` and a
  name in `/tmp` or in a directory that others may enter, under a file mask
  that lets others write (000), another user could connect in between, and
  that connection was served once the agent started. The file mask is now
  set for the call that makes the socket, and the agent closes a connection
  that another account made.

Library: three new public functions, `qssh::agent::bind_socket`,
`qssh::agent::check_agent_peer` and `QsshAgent::serve`.

- Tested: the new tests fail on 0.8.0's code and pass here. With the
  programs alone, a Falcon-512 key and a SPHINCS+ key go from `qssh-keygen`
  through `qssh-add` to a signature by the agent that verifies. On Linux,
  with two accounts: `qssh-add` refuses a socket that the other account
  serves and has opened to everyone, where 0.8.0's `qssh-add` talks to it.
  A file sent to a 0.8.1 server by the 0.8.1 `qscp`, then by the 0.8.0 one,
  the directory watched meanwhile: sixteen hexadecimal digits in the first
  name, a process number in the second.
- 0.8.0 and 0.8.1 with each other, tried both ways on Linux with the two
  tests that start the programs: commands, git and rsync through `qssh`,
  and file copy through `qscp`, against the library's server inside the
  tests. Not tried between the two versions: a keyboard session,
  forwarding, `qsshd` itself.
- Not shown by a run: agent forwarding refusing a socket that another
  account serves (it is the check `qssh-add` makes, which is shown).
- Removed from the repository: `docs/AUDIT_CERTIFICATE.md`, a count of
  files generated by a tool in February 2026, whose title could be taken
  for an audit. qssh has not had an external security audit.

## 0.8.0 (2026-12-11): no C in what qssh is built from, and security fixes

Up to 0.7.1 three things brought C into the binaries: the `zstd` and `lz4`
crates, which compile the C libraries, and `reqwest` with `native-tls`,
which links OpenSSL on Linux. All three are gone. Same protocol (0.5).

This release also corrects security defects that 0.7.1 has too: see
"Security fixes" below. Servers and clients should both be upgraded. Two of
the fixes change what a server accepts: one can lock an account out (the
`authorized_keys` line), and one limits how many connections from one
address may be logging in at the same time (the first line). Read both
before upgrading a server.

The number is 0.8.0 and not 0.7.2 because four things change for those who
used them: an https address needs a build made with `--features https`, the
`qkd` feature no longer reads a PKCS#12 file, SFTP listings give times in
UTC, and building needs Rust 1.87 or later (1.89 with the `https`
feature).

- **Compression is in Rust.** `lz4_flex` and `ruzstd` replace `lz4` and
  `zstd`. The formats are unchanged: the tests read what the C libraries
  wrote. The Rust zstd encoder has one level, close to level 1 of the C
  library, so its output is larger than before. Both decoders now refuse to
  produce more than 64 MiB. (No connection uses compression today: nothing
  calls `set_compression`.)
- **The default build has no TLS library.** qssh's own protocol never used
  one. The web requests in its code (the guard's judge, and a client for a
  random number endpoint that no program calls) are plain http by default,
  and an https address is refused with a message that says to build with
  `--features https`. The guard refuses an https
  judge at start, and does not fall back to sending log lines in the clear.
- **New `https` feature**, which `qkd` turns on: TLS in Rust, rustls with
  the `rustls-rustcrypto` provider. That provider is a pre-release and its
  authors write that it is not for production.
- **`qkd`: PEM files only.** A PKCS#12 client certificate (`.p12`) is no
  longer read; reading it was OpenSSL's work. `QSSH_ALLOW_INSECURE_TLS=1`
  now turns off every check of the server's certificate, its name included.
  The unused `winterfell` dependency, which brought `blake3` and its C code,
  is removed.
- **SFTP listings give the modification time in UTC**, no longer in the
  server's time zone: local time needed `chrono`'s clock feature, whose
  dependencies include code that is not Rust.
- `scripts/check-zero-c.sh` fails if a crate known to compile C or to wrap
  a C library is in the graph, for the default, no default and all feature
  sets, and CI runs it. It goes by name.
- Needs Rust 1.87 or later (`ruzstd`), and 1.89 with the `https` feature
  (`aes` 0.9.4, which the TLS provider brings).
- **Docker.** 0.7.1's image did not build: its Rust 1.85 was too old for
  the lock file. The Dockerfile now builds on Rust 1.89, without OpenSSL's
  development files, and its programs do not link `libssl`. Two more
  defects are corrected: cargo kept the placeholder programs of the caching
  step instead of compiling the real ones, and the default feature set
  named `hybrid-kex`, which does not compile (in 0.7.1 either). The default
  is now `sftp`.
- The lock file names `pin-project-lite` 0.2.19 and `ecdsa` 0.17.1. The
  versions it named before (0.2.17, and 0.17.0 under the `https` feature)
  were withdrawn from crates.io on 2 and 9 December 2026.

### Security fixes

Found by a review of the code before this release. Every one of these
defects is in 0.7.1 too.
[SECURITY-ADVISORY-0.8.0.md](SECURITY-ADVISORY-0.8.0.md) says who is
concerned and what to do; [SECURITY.md](SECURITY.md) lists what this
release does not fix.

- **`qsshd`: connections that never log in could end the daemon.** A
  connection that sent nothing was kept for ever, such connections were not
  counted by `--max-connections`, and when they had used up the daemon's
  file descriptors the daemon exited, with every session open on it. A
  connection now has `--login-grace-time` seconds to log in (120 by
  default), at most `--max-startups` connections may be logging in at the
  same time (100 by default), at most `--max-startups-per-source` of them
  from one address (10 by default; one /64 of IPv6 addresses counts as one
  address), and an error of `accept` no longer ends the daemon.
  `--max-connections` is asked again when a login ends: connections that
  were logging in at the same moment could pass it. **This changes
  behaviour:** while ten connections from one address are logging in, one
  more from that address is closed at once. Where many clients reach the
  server from one address at the same moment, raise
  `--max-startups-per-source`. With these defaults, ten addresses can still
  hold all the places of `--max-startups`.
- **`qsshd`: a session's terminal was inherited by other processes.** The
  descriptors of a session's terminal were inherited by every process the
  daemon started while the session lasted, another session's included.
  They are now closed in every process the daemon starts. On Linux the
  terminal is opened that way in one step. On other systems it takes two,
  and a process that another session starts between the two still inherits
  it.
- **`qsshd`, agent forwarding:** the forwarded agent's socket was given to
  the account after its directory, by a call that follows links. The socket
  is now given first, and a link is never followed.
- **`authorized_keys` is checked before it is read.** It must be an
  ordinary file of at most 1 MiB, owned by the account or by root, that
  nobody but its owner may write. The same is asked of the directories it
  is in, from its own (`.qssh`, or `.ssh`) up to the account's home, and of
  those it is named through when the name is a link. **This changes
  behaviour and can lock an account out:** a file with mode 0664 or 0666
  is now refused, and so is a file whose directory or whose home has mode
  0775 or 0777, as OpenSSH refuses them. Under a file mask of 002 those are
  the modes that `mkdir` and an editor give. Before upgrading a server, run
  `chmod go-w` on each account's home, on its `.qssh` and on its
  `authorized_keys`. What a refused line holds is no longer written to the
  log.
- **`qssh -J` with `-P`** sent the destination's password to every jump
  host. Jump hosts are now logged in to with the key only.
- **`qssh-agent`** refuses to put its socket in a directory that others
  control. It says so and prints nothing for the shell, so that
  `eval $(qssh-agent)` is not left with the name of a socket the agent
  refused. Its own directory is now `/tmp/qssh-agent-<random>`, which the
  agent makes, and no longer `/tmp/qssh-agent-<pid>`. A locked agent can no
  longer be locked again with another passphrase. Without
  `QSSH_AUTH_SOCK`, `qssh-add` no longer tries a path in `/tmp`: it says
  that the variable is not set.
- **`qssh-keygen`** creates the private key file for its owner alone from
  the moment it exists, and replaces a file that is there instead of
  writing into it.
- **`qscp`: a copy has the file's permissions less the file mask**, as
  `scp` gives. Before, without `-p`, a file that was its owner's alone
  arrived readable by everyone. A copy that is arriving is private.
  (Corrected after publication: this entry said "under a name that is not
  reused". That holds for a copy from a server; the name of a copy to a
  server can still be predicted, see SECURITY.md.) **This changes
  behaviour:** copies of read-only files are read-only.
- **SFTP and `qscp -p`** no longer end with a panic on a file dated before
  1970 or on a time no clock holds. An SFTP read is answered with at most
  256 KiB, whatever length the client asks for. A connection whose task
  panics no longer keeps its place in the server's table. `qscp` receives a
  file dated before 1970, which it could not; with `-p` the copy is dated
  1970.
- **Web requests** (the guard's judge, the random number client, the key
  manager client) follow no redirect. A request to this machine uses no
  proxy, whatever the environment names. A request to another machine uses
  the proxy the environment names, as before.
- **`qssh-guard`:** the fixed rules no longer wait for the judge's answer,
  and neither does a request to stop: the guard stops the server and ends
  at once.
- **`qssh-guard`: a judge on another machine must be an https address.**
  With `JudgeOffMachine yes` an `http://` judge on another machine was
  accepted: the log lines went there in the clear, and whoever was on the
  way could answer in the judge's place. It is now refused at start.
  **This changes behaviour:** such a judge needs a build made with
  `--features https`. A judge on the machine itself is not concerned.
- **`qsshpass` is removed.** It did not log in with a password: nothing
  reads the `QSSH_PASSWORD` variable it set, and `qssh -P` asks on the
  terminal. What it did do was write the password to the standard input
  of `qssh`, which is what a session sends to the remote shell.
- The audit log is created for its owner alone. A file that is already
  there keeps its mode.
- **The lock file names corrected versions of seven crates** for which
  advisories were published: `serde_json` 1.0.157, `url` 2.5.9 (with
  `form_urlencoded` 1.2.3) and `anyhow` 1.0.105, which every build
  contains; `rustls` 0.23.49 and `rustls-webpki` 0.103.17, under `https`;
  `crossbeam-epoch` 0.9.21 and `rustix` 1.1.6, which only the tests use.
  It concerns builds made with `--locked`. Two advisories stay open, on
  `tokio` and, under the optional `libp2p-transport` feature, on
  `curve25519-dalek`: see SECURITY.md.

For those who use qssh as a library: `QsshServerConfig` has three new
public fields, `login_grace_time`, `max_startups` and
`max_startups_per_source`. Code that builds it with `QsshServerConfig::new`
is not affected; code that writes the structure out field by field must
name them. There are three new public functions:
`qssh::http::client_builder_for`, `qssh::agent::prepare_socket_directory`
and `qssh::agent::new_socket_directory`.

## 0.7.1 (2026-12-03)

One defect of 0.7.0 on Linux servers, found the day it was released. Same
protocol (0.5): 0.7.1 and 0.7.0 work with each other, and it is the server
that needs the new version.

### A shell whose input has ended is told so until it leaves (2026-12-03)

- **`echo command | qssh host` could hang on a Linux server.** When a
  client's input ends, the server tells the shell's terminal with its
  end-of-input character (Ctrl-D). It said so once. That character only
  means "end" to a reader waiting at the start of a line: said while the
  shell was still starting, or while a command ran, it was lost on Linux,
  the shell came back to its prompt, and the session never ended. The
  server now says it again, after 100 ms and then at growing intervals up
  to a second, until the shell exits.
- No change of protocol, and nothing changes for a session at a keyboard,
  for `qssh host command`, for file copy or for forwarding: only a shell on
  a terminal whose input ends is concerned.
- Found by the first runs of the 0.7.0 suite on Linux (the release was
  tested on macOS, where the terminal keeps the character). One run in
  three failed on GitHub's machine, and about one in eighty in a loaded
  Linux container. With the input ending under a running command it failed
  every time in the container; `tests/shell_session.rs` now has that case,
  and it passes there with the fix.
- Also from those runs: the agent forwarding test took the way macOS ends
  a refused Unix connection for the only one (Linux resets it), and CI now
  runs every test file even when one fails.

## 0.7.0 (2026-12-03), protocol 0.5

The work of 21 and 22 November 2026, after the released 0.6.0 was put to
daily use on real servers: the defects that use showed are fixed, commands,
file copy and forwarding work as with ssh, and `qssh-guard` is added.
**It does not interoperate with 0.6.0: upgrade servers and clients
together.** The sections below are in the order the work was done, newest
first.

### qssh is called as ssh is: git and rsync ride on it (2026-11-22)

No change of protocol: this client talks to the servers of the section
below.

- **`qssh host command arguments`**, as with ssh, beside `-c 'command'`.
  Also `-l name`, `-o Name=value` (understood: `Port`, `User`, `HostName`,
  `StrictHostKeyChecking`, `UserKnownHostsFile`, `BatchMode`; any other is
  accepted and has no effect), `-n`, `-q`, `-G`, `-t`, `-T`, `-x`, `-a`.
  `StrictHostKeyChecking=no` is taken as `accept-new`: a host key that
  changed is still refused. `-i` is refused, not ignored: qssh cannot be
  told which key file to use on the command line.
- **What it gives.** `GIT_SSH_COMMAND=qssh git ...` and `rsync -e qssh ...`
  work as they are (git asks `-G` first, to learn that the program takes
  ssh's options). An OpenSSH connection can also be carried inside qssh:
  `ssh -o ProxyCommand='qssh user@host nc 127.0.0.1 PORT' ...`.
- **qssh's own input and outputs are read and written whatever mode they
  were handed over in** (`src/stdio.rs`). rsync hands the program it calls
  an output in non-blocking mode. A write told "try again" was taken for
  an error in the middle of a buffered write, bytes of the conversation
  were lost, and rsync waited for ever. Found by the test below.
- Tested against a real server inside the test, with the real `git` (push,
  list, clone, fsck, a second commit pushed and pulled) and the real
  `rsync` (send, update with a deletion, bring back) of the machine.
- Tried on the storage server the same day: rsync both ways, the whole
  history of this repository pushed to a plain repository there and
  cloned back (169 commits, fsck clean), and git to the git service with
  its ssh carried inside qssh.
- Not done: `-W` (ssh's own way to carry a connection, in place of `nc`),
  `-i`, `ControlMaster`. A terminal for a command (`-t`).

### Protocol 0.5: flow control per channel, and what "like ssh" still lacked (2026-11-22)

**Both ends must be upgraded together: a 0.4 peer is refused at the
version check.**

- **Flow control per channel.** Each side sends on a channel only what its
  window allows (1 MiB), and room is given back (`WindowAdjust`) as the
  data is really taken: written to the TCP connection, to the command, to
  the terminal, to our outputs. A reader that stops reading (a forwarded
  connection nobody reads, a command whose output goes into a program that
  waits) stops its own sender after about one window, and nothing else.
- **What it replaces.** Until 0.7.0 every channel announced a window that
  nothing counted. Data waited in a queue of fixed length, and when one
  was full the task that reads the connection waited with it: one stuck
  reader held up every other channel of the connection, on either side.
- The transport counts the windows itself (`src/transport/flow.rs`), in
  `send_message` and `receive_message`: no path can send or receive data
  outside them. A peer that sends more than a window allows is cut off.
  Data for a closed channel is dropped, and is no error. A message of at
  most half a window is never sent in pieces.
- **A caller dropped while it waits no longer damages the connection.**
  Every frame is written to its end by a task of its own, and a frame
  partly read stays with the connection. Until 0.7.0 a `select!` that
  moved on, or an aborted task, could leave half a frame written or read,
  and everything after it was unreadable.
- **A command that echoes a large input** no longer stops both sides: the
  client sends the input beside writing the output, not from the same
  loop.
- **Password login works.** The server read the password file into one
  object and checked passwords against another, empty one: none was ever
  right. Repaired, with what that fault was hiding:
  - `qssh-passwd -d` stored the empty password instead of removing the
    entry. It now removes it, and an empty password is never right;
  - the file was written readable by all. It is now its owner's alone,
    written in one step, and a file others may write is not used;
  - `qssh -P` did nothing for anyone who had a key. A password asked for
    is now what is used;
  - `qssh-passwd` no longer overwrites a file it could not read.
  The passwords are qssh's own (`qssh-passwd`, `/etc/qssh/passwords`),
  never the system's. `qsshd --no-password-auth` refuses them all.
- **`qsshd --gateway-ports no|yes|clientspecified`**, as OpenSSH: who may
  reach a listener a client asks of the server (`-R`). The default is
  `no`: the server's own machine only.
- **A command's text is no longer in the log or the audit record** at the
  ordinary level: a command line can carry a secret. Both say that a
  command ran and how long it is, the audit record adds its fingerprint
  (SHA3-256), and the text is shown at the debug level (`qsshd -v`).
- **Agent forwarding (`-A`) carries its connections like forwards.** On the
  server each connection to the forwarded socket read the session's
  connection beside the session's own reader, and took its messages. And
  **the client carried a channel to its agent whether or not `-A` had been
  given**: any server it logged in to could have had its agent sign. Such
  a channel is now refused unless asked for. A command, and not only a
  shell on a terminal, is told where the socket is, as `QSSH_AUTH_SOCK`
  (this agent does not speak OpenSSH's protocol, so not `SSH_AUTH_SOCK`).
- **X11 forwarding refuses in words.** It never forwarded a display, and
  trying could damage a session. The server refuses the request and says
  why; `-X` and `-Y` warn and go on. Still to be built.
- **`--qkd` says what it does: nothing yet.** No key from a QKD key service
  is used: the client could fetch one and mix it in, but the server's half
  never existed, so such a session could not have been read by its other
  end. The options say so and the client warns. A build with the `qkd`
  feature no longer asks a key service at all (it sent the first 16 bytes
  of the fetched key unencrypted as a "proof").
- **`qssh host -c command` returns when the command has ended**, also when
  forwards were asked for with it (on the command line or in the settings
  file): they are served only as long as one of them still carries a
  connection, as with OpenSSH. Until 0.7.0 the program then stayed until
  Ctrl-C, so a scripted command through a host with a `LocalForward` line
  never returned. `-N` is the way to keep forwards up.
- **A command does not stay behind when its client leaves** with its output
  stuck: whoever waits for room on a connection that has ended is told.
- Tested against a real server inside the tests: four forwards stuck at
  once (a reader that does not read and a target that does not read, on
  each side) while twelve conversations pass on the same connection, then
  64 MiB through each, exact; a command with 40 MB of unread output; an
  echo of 24 MiB; a command that ignores its input; passwords right, wrong,
  empty, taken away; a stand-in agent reached through the forwarded socket
  by eight conversations at once. Planted mistakes: 15 of 15 caught for
  flow control; 16 of 17 for the rest (the one not caught changes nothing
  a program can see; it showed a path without a test, which now has one).
- Tried on the storage server the same day: git answered through a forward
  five times out of five while 200 MB of a command's output on the same
  connection sat unread for 15 seconds, then all of it arrived; 30 MB
  echoed back intact; one login with a password given by `qssh-passwd`,
  refused once the password was taken away.
- Not done: logging in with a key held by the agent (the agent is
  forwarded, but no qssh login uses an agent yet); X11 forwarding; QKD
  keys.

### Protocol 0.4: a command's streams (2026-11-22)

**Both ends must be upgraded together: a 0.3 peer is refused at the
version check.**

- **A command now has its input, its two outputs and no limit.** What the
  client sends is the command's standard input, and the end of it is
  passed on; standard output and error output come back apart
  (`ExtendedData`, new, carries the error output), in chunks of at most
  16 KiB, as they are produced; then the exit status.
- **What it replaces.** Until 0.6.0 a command was given no input
  (`qssh -c 'cat > file' < local` wrote an empty file); the server ran it
  to its end and put its whole output in one message, which the transport
  refuses above 1 MiB, so a larger output came back as nothing, not even
  an exit status; error output was mixed into the rest; the client turned
  output into text, which mangles bytes; and it gave up after 30 seconds.
- `qssh -c` connects its own input and outputs to the command's and leaves
  with the command's exit status (255 when the connection is lost).
- Library: `QsshClient::exec_stream(command, stdin, stdout, stderr)`.
  `exec_with_status` is kept and returns both outputs together as text.
- Tested against a real server inside the test: 5 MB of binary data each
  way, input through `cat`, the end of input, the two outputs apart, exit
  statuses, output arriving while the command runs, a command of 32
  seconds. Six planted mistakes: five caught by the tests, the sixth by a
  check at compile time added for it.
- Not changed: a command whose client went away keeps running until it
  writes to an output nobody reads.

### Found on a real server on the first day (2026-11-22)

- **`qscp` reported a copy as done under a key with a forced command.**
  The server ran the forced command instead of the copy, and its status
  of 0 was taken for the copy's. Every script `qscp` sends now ends by
  saying a word drawn for that one run, and a copy is done only when the
  word came back (`src/copy.rs`).
- **The guard counted one refused login as two.** qsshd writes two lines
  for a refused key (why, then "Authentication failed") and both were
  counted: with `MaxRefusals 5` the service stopped at the third refused
  login. Only the line every refused login ends with is counted now.
- **Every log record of qsshd is on one line** (`src/logline.rs`). Text
  chosen by a client is written to the log (a command, a goodbye, a
  forward's target): with a line break in it, the rest stood on a line of
  its own and read like a line written by the server. Control characters
  in a record become spaces, and a very long record is cut.
- **A malformed login name is refused before anything is written with
  it.** A password attempt wrote the name to the log as it came, from a
  client that had not logged in (`tests/log_lines.rs`).

### Forwarding carries whole conversations (2026-11-22)

- **Each direction of a forwarded connection ends by itself**, as with
  TCP (`port_forward::bridge`, used by every forward on both sides). The
  first direction to end used to close the other: a program that sends
  its request, closes its sending half and waits for the answer never got
  the answer.
- **A forward can be used while the session's shell is open.** The
  shell's loop reads the connection; it dropped every message that was
  not the shell's, so a forward opened after the shell had started was
  never served. Those messages are now served beside the shell.
- **The server reaches a forward's target in a task of its own**, with a
  limit of 20 s. It did so inside the session's message loop: while an
  address did not answer, nothing else of the session moved.
- **Forward channels take their numbers from counters**, in ranges of
  their own for the client's and the server's. They were drawn at random
  below 65536.
- **A listener asked of the server (`-R`) is on the server's own machine
  only.** The client's default was every address, and the server bound
  whatever was asked; it now binds its loopback address in every case
  (there is no setting to widen it). `-L` and `-R` take an optional bind
  address in front.
- **`qssh -N`**: no shell and no command, only the forwards, kept up
  until the connection ends or Ctrl-C.
- A forward the other side cannot serve is refused with the channel's
  close instead of a wait for a timeout; a forward's first data can no
  longer be lost between its accept and its registration.
- Not done: flow control per channel. A forward whose reader stops
  reading holds up the rest of its connection.

### File copy works for every account (2026-11-22)

- **`qscp` copies over the command path** (`src/copy.rs`,
  `tests/file_copy.rs`), as the account, where it used the SFTP subsystem,
  which a root qsshd refuses to every account but root. A file is streamed
  a chunk at a time (it was read whole into memory). To the server, it
  goes to a temporary file that is moved into place only when the number
  of bytes that arrived is the size announced: a copy cut short leaves
  nothing behind and does not replace the file that was there.
- `-r` copies directories both ways (it only went up, and built its
  `mkdir -p` from an unquoted name). Names are handed to the remote shell
  quoted; names listed by the server are refused if they would write
  outside the destination. Links are not followed, and are reported.
- `-p` keeps permissions and modification time, both ways; without it an
  executable stays executable.
- `qscp` reads `~/.qssh/config` as `qssh` does (HostName, Port, User,
  host key policy); the user name may be left out; several sources may go
  into a directory. `-P` has no default of its own any more.
- A key with a forced command cannot copy this way: its command runs.

### A key's restrictions are enforced; the programs say what they use (2026-11-22)

- **A key's restrictions are enforced.** `authorized_keys` lines may
  start with `command="..."`, `from="..."`, `no-pty`,
  `no-port-forwarding`, `no-agent-forwarding`, `no-X11-forwarding`,
  `restrict` and the words that switch one thing back on after it. qsshd
  read them and enforced none: a restricted key had full access. Now
  (`src/restrictions.rs`, `tests/key_restrictions.rs`):
  - `command=`: every command and every shell request runs that command;
    what was asked is in `QSSH_ORIGINAL_COMMAND` (and
    `SSH_ORIGINAL_COMMAND`); file transfer is refused.
  - `from=`: the key is accepted only from the listed addresses, networks
    or address patterns; `!` excludes. Host names are not supported.
  - `no-pty`: no terminal; a shell request gets the shell on pipes, with
    its error output apart, and the client is told (new message
    `RequestFailure`) and leaves its own terminal in its ordinary mode.
  - `no-port-forwarding`: refused in both directions; the agent and the
    display likewise.
  - **A restriction qsshd does not enforce refuses the key**
    (`environment=`, `permitopen=`, `permitlisten=`, `tunnel=`,
    `expiry-time=`, `principals=`, `cert-authority`, any unknown word, a
    line that does not parse): a key is never let in with fewer
    restrictions than its line asks for.
  - A certificate's `permit-pty`, `permit-port-forwarding`,
    `permit-agent-forwarding` and `permit-X11-forwarding` extensions are
    enforced the same way: one that is absent is a restriction.
- **The end of the client's input is sent as such** (`Eof`), where the
  shell client sent the byte of Ctrl-D: the server passes it to a
  terminal as Ctrl-D and closes the input of what runs without one.
  Client and server of this version must be used together.
- **The start-up lines are true.** Client and server printed "Transport:
  Quantum-native (768-byte indistinguishable frames)": that transport is
  not connected to any connection, and frames are as long as their
  messages. The server printed "Post-quantum algorithms: SPHINCS+,
  Falcon" and the client the `--pq-algo` value (SPHINCS+ by default): no
  handshake uses SPHINCS+. They now print the key exchange and the key
  type in use. `--pq-algo`, `--quantum-native` and `--classical` are still
  accepted, say in their help that they have no effect, and the first two
  warn when given. The client's warning that "Kyber" is vulnerable, in a
  program whose key exchange is ML-KEM, is gone.

### Two connections of one account are two sessions (2026-11-22)

- The server's table of connections was keyed by the login name. A second
  connection of the same account replaced the first one's entry (its
  channels and their terminal settings), the end of either connection
  removed the entry of both, and the connection limit counted names. Each
  connection now has a key of its own.
- Tested with two connections of one account, the first ending before the
  second opens its shell; the test fails with the old keying.

### A shell session ends with the shell (2026-11-22)

- **The client returns when the remote shell exits.** It kept waiting for
  a key: the closed channel was not handled. `qssh host` now leaves with
  the shell's exit status, which the server sends.
- **The end of piped input no longer ends the session at once.** It is
  passed to the shell as an end of input, and what the shell still prints
  arrives (`echo ls | qssh host` printed nothing before).
- **The shell's last output is sent before the end is announced** (it was
  cut by aborting the task that carried it).
- Library: `QsshClient::shell_with_io(stdin, stdout, raw_terminal)` and
  `shell_with_status()`.
- One test against a real server and a real shell; four planted mistakes
  that bring the old behaviour back, each caught.

### Nothing typed in a shell goes into a log line (2026-11-22)

- The server's shell handler logged, at INFO, every chunk a client sent,
  with its content: what was typed in a shell, passwords included, was in
  the system journal in clear. It now logs sizes only, at trace level.
  **On a 0.6.0 server, set `RUST_LOG=info,qssh::shell_handler_thread=warn`
  in `/etc/qssh/qsshd.env` and restart it.**

### Two defects of 0.6.0, found by using it (2026-11-22)

- **`qssh -p 22222` was ignored when ~/.qssh/config had a `Port`.** The
  option's default was 22222 and it was honoured only when it differed
  from it, so the client dialled the config's port. A port given on the
  command line now always wins (`choose_port`).
- **qsshd said "Loaded N authorized keys" for a file that decides
  nothing.** `--authorized-keys` (which the packaged unit sets to
  `/etc/qssh/authorized_keys`) is read and counted, and no login is
  decided from it: qsshd reads each account's `~/.qssh/authorized_keys`,
  or `~/.ssh/authorized_keys` when the first does not exist. An
  administrator who removed a key from the `/etc` file revoked nothing.
  The behaviour is unchanged in this commit; the start-up line now says
  what the file is and is not. Whether the file should decide is open.

### qssh-guard: qsshd under a guard that stops it (2026-11-21)

- **`qssh-guard --config FILE -- qsshd ...`** (`src/bin/qssh-guard.rs`, the
  rules in `src/guard.rs`) runs qsshd as its child, passes its log on
  unchanged, and stops it when a line trips a rule: a connection from an
  address that is not allowed, a login name that is not allowed, too many
  refused logins inside a window, a kind of forwarding that is switched
  off, or a server program whose SHA-256 is not the expected one.
- **A stop stays a stop.** The guard kills the server first, then writes a
  marker (`LatchDir`, mode 0600, never over another), then runs the
  `Notify` program, and exits with status 86. While a marker exists the
  guard starts nothing. `packaging/qsshd-guarded.service` does not restart
  on 86. A person reads the marker, removes it and starts the service.
- **A judge, optional:** a small model behind a chat completions address,
  shown the recent lines, which answers `NORMAL` or `SUSPICIOUS`. It can
  only add a stop: no answer of it cancels a rule or resets a count, and
  only the word `NORMAL` is a clearance. Its address must be on the same
  machine unless `JudgeOffMachine yes`, since log lines hold addresses and
  login names.
- **What it is not.** It sees what qsshd logs and nothing else. It does not
  make qsshd correct. Whoever can reach the port can stop the service on
  purpose (one login attempt under a name that is not allowed is enough):
  that is the trade it makes. The rules only move toward a stop, so lines
  added to the log can cause one and cannot prevent one.
- **Notice by mail:** `packaging/qssh-guard-mail RECIPIENT` hands one
  message to the machine's own mailer (`msmtp -t`, else `sendmail -t`). It
  holds no password. What came from the log goes in the body only. When no
  mail went out it says so, ends with status 1, and the notice is kept in
  `/var/log/qssh-guard-notices.log` either way. Tested with a stand-in
  mailer; no real mail was sent by it yet.
- 13 unit tests and 11 tests of the program around a stand-in server; 15
  planted mistakes, each caught (two of them only after two tests were
  added). Run once on a real service, on one machine, without a judge.
  The judge was tested against a stub, not yet against a real model.

## 0.6.0 (2026-10-15), security release, protocol 0.3

Fixes four security defects found in 0.5.0 and earlier by a source review
made for a cryptography bill of materials (CBOM) on 2026-10-14. Details,
affected versions and upgrade notes: [SECURITY-ADVISORY-0.6.0.md](SECURITY-ADVISORY-0.6.0.md).

- **Certificate login trusted any certificate authority** (critical,
  0.4.0 to 0.5.0). qsshd now accepts user certificates only from CA keys the
  administrator lists with `--trusted-user-ca-keys`; without it, certificate
  login is off. The CA signature is checked against the configured key, an
  empty principal list matches nobody, and certificate extensions are
  serialized in a fixed order so a certificate verifies after a round trip.
  (`4726056`)
- **The server was never authenticated** (high, every release up to 0.5.0).
  qsshd now signs the session, which hashes the whole handshake transcript
  and the ML-KEM shared secret, with its persistent Falcon-512 host key; the
  client verifies the signature and checks the key against
  `~/.qssh/known_hosts` before it sends a password or a signature. A changed
  or revoked host key is always refused. User signatures are bound to the
  session and the login name. (`4242042`)
- **Sessions ran with the daemon's identity** (high, every release up to
  0.5.0). Only local accounts can log in; shells and commands run with the
  account's uid, gid and groups; a qsshd that is not root serves only its own
  account. SFTP runs inside qsshd and is therefore refused by a root qsshd
  for accounts other than root. (`e54e6d2`)
- **ML-KEM moved to ml-kem 0.3.3, through `paraxiom-pqc` 0.2.1** (added
  2026-11-19). The 0.2.x line that 0.5.0 used indexes a table with secret
  values when it samples noise, a timing side channel fixed upstream in
  0.3.3. Sizes on the wire are unchanged. A decapsulation key is now held as
  its 64-byte seed.
- **Downgrade to `FalconSignedShares`** (medium, 0.4.2 to 0.5.0). Neither
  side offers, selects or accepts it any more, the server has no fallback,
  and the negotiation is covered by the host signature. (`2a3ecca`)
- Also fixed: login names are validated before they are used in a path;
  `known_hosts` entries on ports other than 22 now survive a reload and
  `*.example.com` no longer matches `evilexample.com`; the packaged
  `qsshd.service` generates its host key with `qsshd --generate-keys`, run
  outside the unit's `ProtectSystem=full` (the 0.5.0 unit ran `qssh-keygen`,
  whose key format qsshd rejects, under `ProtectSystem=full`, which makes
  `/etc` read-only, so it could not create a usable key and the service could
  not start until an administrator made one by hand; found by reading the
  unit, not by running it); `qsshd --generate-keys` never overwrites an existing key;
  `PqKeyExchange::clone` copies the key instead of generating a new one;
  agent-forwarding sockets live in a private per-request directory owned by
  the account; remote forwarding of ports below 1024 is refused for non-root
  accounts; a root qsshd gives the session's terminal to the account with
  group `tty` and mode 0620 (0600 where there is no `tty` group), never to
  the account's primary group, which other users can share (`staff` on
  macOS).
- Packaging: the `qsshd.service` start-up step moves a file at
  `/etc/qssh/host_key` that qsshd cannot load (for example a key made with
  qssh-keygen) to `host_key.pre-0.6.0`, then generates a key. The unit was
  not run under systemd for this release. The
  Docker entrypoint creates a local account for each valid name in
  `/etc/qssh/authorized_keys` (0.6.0 refuses names that are not local
  accounts), gives the account its `.qssh` directory, and moves a host key
  stub aside instead of overwriting the key file; its old test (a line
  starting with `#`) could match inside a real binary key. The Docker
  entrypoint was checked with `bash -n` only; it was not run in a container
  for this release.
- The published crate now contains only the code, tests, README, CHANGELOG,
  SECURITY, this release's advisory, the licences, the systemd files and
  `docs/PACKAGING.md`. The other design notes in `docs/` predate the
  2026-10 review and overstate what was verified; they stay in the
  repository and are not release documents.

**Breaking changes. Upgrade both ends together.**

- Protocol 0.3. A 0.6.0 qsshd refuses 0.5.x clients at the version check
  (server log: "protocol 0.2 is not supported"; the 0.5.x client reports
  "Expected ServerHello"). A 0.6.0 client cannot read a 0.5.x server's hello
  and stops with "Deserialization failed". Neither falls back; both checked
  locally with the 0.5.0 and 0.6.0 binaries.
- qsshd needs a persistent host key: create it once with
  `qsshd --generate-keys --host-key /etc/qssh/host_key` (the packaged unit
  does this on first start) and give its fingerprint to users out of band.
  If `/etc/qssh/host_key` holds a key qsshd cannot load (for example one
  made by hand with qssh-keygen to get the 0.5.0 service started), the 0.6.0
  unit moves it to `host_key.pre-0.6.0` and generates a new key. For other
  installs, move such a file aside yourself, then run
  `qsshd --generate-keys` (it never overwrites an existing file).
- Reissue user certificates. Certificates are now signed over their
  extensions in a fixed order; a 0.5.0 certificate with more than one
  extension (the default user extensions are several) was signed in hash
  map order and will usually fail verification. Since 0.5.0 also accepted
  certificates from any CA, reissue them all from a CA you list with
  `--trusted-user-ca-keys`.
- Docker: login names in `/etc/qssh/authorized_keys` become local accounts
  in the container at each start (see above). Names that are not valid
  login names are skipped, and so are existing system accounts other than
  `root` (only accounts whose home is `/home/<name>` are provisioned, so a
  key comment such as `x@bin` cannot change `/bin`). Keys are routed to an account only on an exact
  name match (the old entrypoint matched substrings, so `bobby@host` also
  went to `bob`). Per-user `authorized_keys` files written by older
  entrypoints persist on the `/home` volume and are not rewritten: check
  them, since sessions now run as the account.
- Clients check the host key. `qssh` and `qscp` ask on the terminal the first
  time (`--strict-host-key-checking ask`, the default); `yes` refuses unknown
  hosts, `accept-new` pins them on first use. `QsshConfig` in the library
  defaults to `Strict`. **qssh-node run as a service has no terminal**, so its
  first connection to a node is refused: provision `~/.qssh/known_hosts`
  first (qsshd prints the line to add) or set `StrictHostKeyChecking
  accept-new` for that host in `~/.qssh/config`.
- The client no longer logs in with a throwaway key when it has no identity,
  certificate or password; it stops with an error.
- qsshd started by an ordinary user serves only that user. SFTP from a root
  qsshd works only for `root` logins.
- Login names must be 1 to 64 characters from `[A-Za-z0-9._-]` (a trailing
  `$` is allowed), not starting with `-` or `.`, and must be local accounts.
  Qualified directory names such as `user@domain` or `DOMAIN\user` (sssd,
  winbind) can no longer log in.
- Library API: `ServerHelloMessage` and `KeyExchangeMessage` lost their
  FalconSignedShares fields; `Message::HostAuth` is new; `QsshConfig` has
  `strict_host_key_checking` and `known_hosts_file`;
  `ServerHandshake::new` takes `impl Into<Arc<PqKeyExchange>>`.

Tests: new regression tests in `tests/cert_auth.rs`, `tests/kex_downgrade.rs`,
`tests/host_key_pinning.rs` and `tests/session_identity.rs`. Adapted to the
0.5.0 API, the host key, relay, session identity and login-name tests fail
on 0.5.0. The switch from root to another account in the child process needs
root to run and was not exercised (`account::tests`, ignored by default).
No external audit; the handshake is not formally modelled.

## 0.5.0 (2026-09-14), protocol 0.2: the in-band rekey rewritten

Fixes the July 2026 rekey desync (busy forward tunnels dying with
`failed to read frame length: early eof` at every hourly rotation; the
Transparence anchoring sidecar was its first casualty).

- **One reader.** Rekey control frames (`RekeyInit`, `RekeyReply`,
  `NewKeys`) are consumed inside `Transport::receive_message` by whichever
  task owns the reader. The timer task no longer reads from the transport,
  so it can no longer steal data frames or lose the reply.
- **Two-phase key switch.** Each side switches its send key right after
  writing its own `NewKeys` (under the writer lock) and its receive key
  right after reading the peer's. Frames are strictly ordered per
  direction, so no frame is decrypted under the wrong epoch. `send_message`
  now takes the writer lock before sequencing and encrypting, which is what
  makes the switch atomic against concurrent senders.
- **ML-KEM-1024 per rotation.** The old rekey derived the new keys from
  Falcon-signed cleartext shares (no forward secrecy across rotations).
  Each rotation now encapsulates to a fresh ML-KEM-1024 key, chained to the
  previous epoch through an HKDF-SHA3-256 salt seeded from the handshake.
- **Protocol 0.2.** 0.1 peers are refused at the version check; a legacy
  `Rekey` message is refused with a protocol error. Both ends must run 0.5.0.
- Tests: `tests/rekey_transport.rs` drives 3000 frames each way with four
  rotations initiated from both sides, checks nothing is lost or reordered,
  and covers the idle, double-initiation and stray-`NewKeys` cases.
- The `key_rotation_interval` default (3600 s) is unchanged and is now safe
  on busy tunnels; the `0` workaround from July is no longer needed.


## 0.4.4 (2026-09-14), documentation only

- README reframed: qssh is its own protocol *by design* (pure Rust, no
  OpenSSH or OpenSSL code, no GSSAPI), not a defect; the 0.4.3 wording read
  as a limitation. Comparison with OpenSSH kept factual: OpenSSH ships hybrid
  post-quantum key exchange; qssh adds post-quantum authentication and a
  single auditable codebase. No code change from 0.4.2.

## 0.4.3 (2026-09-13), documentation only

- README rewritten to state what qssh is and is not: its own protocol, not
  wire compatible with OpenSSH; OpenSSH already ships hybrid post-quantum key
  exchange by default; qssh adds post-quantum authentication. Verification
  claims reduced to what is reproduced (71 Lean conformance lemmas; Kani and
  Verus harnesses not run in CI; protocol security not verified). No code
  change from 0.4.2.

## 0.4.2 (2026-09-13), security release

- **Default key exchange is now ML-KEM-1024.** Before this release the default,
  `FalconSignedShares`, derived the session key from values exchanged in
  cleartext: authentication only, no confidentiality against a passive
  observer. (`e4bc533`)
- **The client honours the configured `KexAlgorithm`.** It previously hardcoded
  the default, so ML-KEM could not be selected from the command line even
  though the exchange existed in the crate. (`d0da415`)
- Regression test guarding the default against falling back to a
  non-confidential exchange. (`583d132`)
- Licence: GPL-3.0-only, or a Paraxiom commercial licence (`fe89b16`); Debian
  package metadata aligned with it.
- Distribution: every crates.io version before 0.4.2 is yanked. The v0.4.1
  GitHub release, the Homebrew formula and the APT package were built from the
  2026-06-19 tag, which predates the fix; they carry the old default and are
  superseded by 0.4.2.

## 0.4.1 (2026-06-19)

- Debian packaging (`cargo deb`), APT repository and Homebrew tap. Same default
  key exchange as 0.4.0, so affected by the issue above. Never published to
  crates.io.

## 0.4.0 (2026-02-23) and earlier

- See the git tags. All affected by the default key exchange issue above;
  0.1.0 and the 0.0.x alphas have no ML-KEM exchange at all.
