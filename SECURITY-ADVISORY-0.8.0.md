# Security advisory: qssh 0.7.1 and earlier

**Fixed in:** qssh 0.8.0 (same protocol, 0.5), 2026-12-11; 0.8.1 completes
the fixes of issue 6 and of the `qscp` point of issue 7
**Affected:** qssh 0.7.1 and earlier releases (the crates.io crate and
programs built from it); ranges per issue below
**Severity:** high (issues 1 to 3), medium (issues 4 and 5), low (issues 6
and 7). The ratings are our own.
**Corrected 2026-12-11, after publication:** issue 6 is rated low and no
longer medium, and no longer says that a private key is sent; the `qscp`
point of issue 7 no longer says that the name of a copy in progress "is not
reused". Each correction is explained where it stands.

## Summary

A review of the code of qssh, made on 2026-12-11 before the release of
0.8.0, found defects that the published 0.7.1 has too. The three most
serious are in the server. Anyone who can reach the port of a qsshd can end
the daemon, and every session open on it, without logging in. On a daemon
that serves several accounts, the processes of one account could hold the
terminal of another account's session. On a daemon running as root, an
account that has logged in could be given a file that is not its own, by a
race it may try as often as it likes. The other issues concern
`authorized_keys`, jump hosts, the agent, `qssh-keygen`, `qscp`, SFTP,
`qssh-guard` and the versions of some dependencies.

qssh 0.8.0 fixes the issues below. Upgrade servers and clients. One of the
fixes can lock an account out of a server: read "What to do" first.

This review is our own. qssh has not had an external security audit. For
issues 2 and 3 the defect was established by reading the code and by tests
of its parts: we did not carry out either attack from end to end (see
"What was tested").

0.8.0 does not fix everything the review found. What is left is listed in
[SECURITY.md](SECURITY.md) under "Known issues, not fixed in 0.8.0",
together with the parts of the code the review did not read.

## How the ranges were established

The files concerned are byte for byte the same in 0.7.1 and in the 0.8.0
code before these fixes, so what was run on the second holds for the first.
For earlier releases we searched the tagged sources of 0.4.4, 0.5.0, 0.6.0
and 0.7.0 for the lines concerned, and ran nothing. Releases before 0.4.4
were not looked at. All releases up to 0.5.0 are unsupported for other
reasons (see [SECURITY-ADVISORY-0.6.0.md](SECURITY-ADVISORY-0.6.0.md)).

## Issues

### 1. Connections that never log in could end the daemon (high)

*Affected: 0.7.1 and earlier (the lines are in every release searched).*

qsshd waited without limit for a connection to log in, did not count such
connections against `--max-connections`, and stopped when it could not
accept a new connection. A client that opened connections and sent nothing
used up the daemon's file descriptors. The daemon then exited, and every
session open on it ended with it. No credentials are needed, only access to
the port.

The number of connections it takes is the daemon's limit of open files:
65536 under the packaged unit, which starts the daemon again after 5
seconds, and often 1024 for a daemon started from a shell.

*Fix:* a connection has `--login-grace-time` seconds to log in (120 by
default); at most `--max-startups` connections may be logging in at the
same time (100 by default), at most `--max-startups-per-source` of them
from one address (10 by default; one /64 of IPv6 addresses counts as one
address), and one more is closed at once; `--max-connections` is asked
again when a login ends; an error when accepting a connection is logged and
no longer ends the daemon.

*Not fixed:* connections from ten addresses or more can still hold all the
places of `--max-startups` and so keep new logins out for as long as they
hold them. Sessions already open are not affected.

### 2. A session's terminal was inherited by the processes of other sessions (high)

*Affected: 0.7.1 and earlier (the lines are in every release searched). The
effect across accounts concerns 0.6.0 to 0.7.1: before 0.6.0 every session
ran with the daemon's identity, which is the subject of the 0.6.0
advisory.*

The descriptors of a session's terminal stayed open in qsshd for the whole
session and were not marked to be closed when the daemon starts a process.
Every process qsshd started in the meantime inherited them: the shells and
commands of other connections included. On a daemon that serves several
accounts (the packaged service runs as root), a process of one account,
started while another account had a terminal session, held that session's
terminal. Holding it allows reading what the session displays and writing
what its shell will read as typed. If the session is root's, that is root.

*Conditions:* an account on the server, and another account's terminal
session open at the moment a shell or command of the first account starts.
A daemon that serves one account only is not concerned.

*Fix:* the descriptors are closed in every process the daemon starts. The
session's own shell still receives its terminal. On Linux the terminal is
opened that way in one step.

*Not fixed:* on systems other than Linux it takes two steps, and a process
that another session starts between the two still inherits the terminal.

### 3. Agent forwarding: a root daemon could be led to give an account a file that is not its own (high)

*Affected: 0.6.0 to 0.7.1.*

For a forwarded agent, qsshd made a directory and a socket and gave both to
the account that had logged in: the directory first, the socket after it,
by a call that follows links. Between the two the directory already
belonged to the account, and a process of that account could arrange for
the daemon's last steps (a change of mode and a change of owner) to apply
to another file. On a daemon running as root, that gives the account a file
of its choice, which leads to root.

*Conditions:* qsshd running as root; an account that has logged in, whose
key may forward an agent (the default), with a process of its own on the
server. It is a race, which the account may try as often as it likes. We
did not win it in a run: the order of the steps leaves the interval open,
and we rate the issue on that.

*Fix:* the socket is given first and the directory last, and the call that
gives a file never follows a link.

### 4. `authorized_keys` was read without any check (medium)

*Affected: 0.7.1 and earlier (no check in any release searched).*

For a login with a key, qsshd opened the account's `authorized_keys` and
read it whatever it was, and did so before the client was authenticated.

- A file that its group or everyone may write was accepted. Whoever could
  write it could log in as the account.
- A file that is not an ordinary file (a link to a device or to a pipe)
  was read too. An account on the server could set one up; one login
  attempt under that name, from anywhere and with any key, then made the
  daemon's memory grow until the daemon ended with every session, or
  blocked one of its threads for good.
- Parts of lines that are not keys were written to the daemon's log.

*Fix:* the file is opened without blocking and checked once open. It must
be an ordinary file of at most 1 MiB, owned by the account or by root, that
nobody but its owner may write. The same is asked of the directories it is
in, from its own up to the account's home, and of those it is named through
when the name is a link: whoever can write one of them can put another file
under the name. What a refused line holds is no longer written to the log.

*Not fixed:* a link to another ordinary file that the account or root owns
is still followed, when the directories on both sides pass the check. The
directories are checked by name, before the file is opened.

### 5. `qssh -P -J` sent the destination's password to every jump host (medium)

*Affected: 0.7.1 and earlier (the lines are in every release searched).*

With `-P` (password login) and `-J` (jump hosts) together, the settings
used for each jump host were a copy of the destination's, password
included, and a password is the first method tried. Each jump host
received the destination account's password, in a form it can read, and
was not logged in to with the key.

*Fix:* the settings for a jump host carry no password: jump hosts are
logged in to with the key only. A jump host that needs a password of its
own cannot be used with `-J`.

### 6. The agent: a socket others could take the place of, and a lock anyone could replace (low)

*Affected: 0.7.1 and earlier (the lines are in every release searched).*

- `qssh-agent` put its socket in `/tmp/qssh-agent-<pid>/` and used that
  directory if it was already there. Another user of the machine who made
  the directory first could put a socket of their own in its place, and
  receive what `qssh-add` sends. With the programs as released that is a
  lock passphrase and requests to list or remove keys, not a private key:
  up to 0.8.0 `qssh-add` cannot load a key file that `qssh-keygen` wrote
  (0.8.1 corrects that), so it sends none. This advisory first said that the
  private key was sent and rated the issue medium. A program that adds a
  key through the library does send it.
- Without `QSSH_AUTH_SOCK`, the client side tried a path in `/tmp` that no
  agent listens on and that another user could.
- A locked agent accepted a second lock request, which replaced its
  passphrase. Whoever reached the socket (with `-A`, the far end of the
  forwarded agent too) could lock it with a passphrase of their own and
  then unlock it.

*Fix:* the agent's own directory is now `/tmp/qssh-agent-<random>`, which
the agent makes for its owner alone. A directory that is given and is
missing is made the same way. One that belongs to someone else, that others
may write (unless it is sticky, as `/tmp` is), or that is named through a
link another account made, is refused, and the agent says so before it
prints anything for the shell. Without `QSSH_AUTH_SOCK`, `qssh-add` says
that the variable is not set. A locked agent refuses a lock request.
0.8.1 completes this: the socket itself is bound before anything is
printed, so a name that another user took first in a directory such as
`/tmp` is refused too, and `qssh-add` sends nothing to a socket that
another account serves.

### 7. Lower severity

- **`qssh-keygen`** wrote the private key into a file and restricted the
  file afterwards. A new file had, while the key went in, the permissions
  the file mask gives (readable by everyone under the usual mask); an
  existing file was written into as it was; a new directory was readable by
  everyone. 0.8.0 creates the file for its owner alone, replaces a file
  that is there, and makes a new directory for its owner alone. *Affected:
  0.7.1 and earlier.*
- **`qscp`** created the files it copied with the permissions the file
  mask gives, whatever the source's were, unless `-p` was given: a file
  that was its owner's alone arrived readable by everyone under the usual
  mask. The copy in progress had a name that could be predicted. 0.8.0
  gives a copy the file's permissions less the file mask, as `scp` does,
  and writes it for its owner alone while it arrives. A copy coming from a
  server has a name that cannot be predicted. In 0.8.0 a copy going to a
  server still has one that can, which this advisory first denied; 0.8.1
  corrects it. *Affected: 0.7.0
  and 0.7.1; earlier releases were not checked for this.*
- **SFTP and `qscp -p`:** a file dated before 1970, or a time no clock
  holds, ended the SFTP session or `qscp` with a panic; an SFTP read asked
  the system for as much memory as the client named, up to 4 GiB; a
  connection whose task panicked kept its place in the server's table.
  All three are corrected; a read is answered with at most 256 KiB.
  *Affected: 0.7.1 and earlier.*
- **Web requests** (the judge of `qssh-guard`, the random number client
  and the key manager client) followed redirects, sending a request's
  content again to the address named, and sent a request meant for this
  machine to a proxy when the environment named one. 0.8.0 follows no
  redirect, and a request to this machine uses no proxy. A request to
  another machine still uses the proxy the environment names.
- **`qssh-guard`** read nothing from the server while it waited for its
  judge's answer, so a slow judge delayed the fixed rules by up to the
  judge's time limit (30 seconds by default). With `JudgeOffMachine yes` it
  also accepted a judge on another machine over plain `http://`: the log
  lines went there in the clear, and whoever was on the way could answer in
  the judge's place. A request to stop the guard also waited for the
  judge's answer. 0.8.0 applies the rules and obeys a request to stop while
  the question is out, and refuses such a judge unless its address is
  https. *Affected: 0.7.0 and 0.7.1 (the guard is new in 0.7.0).*
- **`qsshpass`** did not log in with a password: nothing reads the variable
  it set. It wrote the password to the standard input of `qssh`, which is
  what a session sends to the remote shell. It is removed. *Affected: 0.7.1
  and earlier.*
- **The audit log** was created with the permissions the file mask gives.
  0.8.0 creates it for its owner alone; a file that is already there keeps
  its permissions. *Affected: 0.7.1 and earlier.*
- **Dependencies.** The lock file of 0.7.1 names versions of crates for
  which advisories have been published since: among them `serde_json`
  1.0.150 and `url` 2.5.8, which every build contains, `rustls` 0.23.40,
  `rustls-webpki` 0.103.13, and the `zstd` crates with their C library,
  which 0.8.0 no longer uses. It concerns builds made with `--locked` and
  packages built from the lock file; `cargo install qssh` without
  `--locked` chooses versions itself. The lock file of 0.8.0 names the
  corrected versions. We did not establish whether qssh reaches the code
  each advisory is about. Two advisories stay open in 0.8.0: see
  SECURITY.md.

## Who is affected

- Anyone running qsshd 0.7.1 or earlier on a port that others can reach
  (issue 1); on a daemon that serves several accounts (issue 2); on a
  daemon that runs as root and has accounts that are not trusted as root is
  (issue 3).
- Anyone who used `qssh -P` together with `-J`.
- Anyone who used `qssh-agent`, `qssh-add`, `qssh-keygen` or `qscp` on a
  machine that has other users.
- Operators of `qssh-guard` with a judge.
- Library users of the `qssh` crate are affected if they use `QsshServer`,
  the agent, or `ProxyConnection`.

## What to do

1. Upgrade servers and clients to 0.8.0. The protocol is the same (0.5),
   so the two need not be upgraded at the same moment.
2. **Before upgrading a server, look at every account's `authorized_keys`**
   (`~/.qssh/authorized_keys`, or `~/.ssh/authorized_keys` when the first
   does not exist), **the directory it is in, and the account's home.**
   0.8.0 refuses a file that its group or others may write, and a file
   whose directory or whose home they may write, as OpenSSH does. The
   account's key logins stop until that is corrected:
   `chmod go-w ~ ~/.qssh ~/.qssh/authorized_keys`. Under a file mask of
   002, `mkdir` and an editor give modes that are refused. The daemon's
   log says what was refused, and why.
3. Where many clients reach a server from one address at the same moment
   (behind one gateway, or started together by a script), give qsshd a
   higher `--max-startups-per-source`: while ten connections from one
   address are logging in, 0.8.0 closes one more from that address.
4. We know of no setting in 0.7.1 that closes issues 1 to 3. Until a
   server is upgraded, limit who can reach its port: issue 1 needs no
   login. Issues 2 and 3 need an account on the server.
5. If you used `qssh -P` with `-J`: the destination's password was sent to
   each jump host named. Change it, unless you trust those hosts as you
   trust the destination.
6. If you used `qsshpass`: the password it was given was written to the
   session's input. Look for it in the shell history of the remote
   account, and change it.
7. On a machine that has other users you do not trust: consider replacing
   keys that were made there with `qssh-keygen` or loaded there into an
   agent whose socket was under `/tmp`, and look at the permissions of
   private files that were copied with `qscp` without `-p`.
8. The audit log: 0.8.0 does not change the permissions of a file that
   exists. `chmod 600` it.
9. `qssh-guard` with a judge on another machine: 0.8.0 does not start with
   an `http://` address there. Give an https address, which needs a build
   made with `--features https`; SECURITY.md says what that feature's TLS
   library is.
10. Library users: `QsshServerConfig` has three new public fields,
    `login_grace_time`, `max_startups` and `max_startups_per_source`. Code
    that builds it with `QsshServerConfig::new` is not affected.

Whether 0.7.1 and earlier are withdrawn from crates.io is decided
separately and will be announced in SECURITY.md.

## What was tested

- New regression tests in 0.8.0. Each of these fails on the code before
  its fix and passes after it: `tests/startup_limits.rs` (the real qsshd,
  given more silent connections than it has descriptors, and more from one
  address than that address may have);
  `tests/terminal_descriptors.rs` (Linux only: the descriptors a process
  started beside a session inherits);
  `a_key_file_that_cannot_be_trusted_is_not_read`;
  `a_key_file_in_a_directory_others_may_write_is_not_read`;
  `a_link_in_a_directory_others_may_write_is_not_followed`;
  `a_jump_host_is_not_sent_the_destinations_password`; the three new tests
  of `src/agent/tests.rs`; `tests/agent_program.rs` (what the agent prints
  for the shell);
  `a_private_key_is_not_written_into_a_file_others_can_read`;
  `a_file_with_any_time_can_be_listed`;
  `a_time_no_clock_holds_is_refused_and_does_not_panic`;
  `a_read_is_not_given_the_memory_its_length_asks_for`;
  `tests/web_requests.rs`;
  `a_judge_that_is_slow_to_answer_delays_no_rule`;
  `a_guard_that_is_asked_to_stop_does_not_wait_for_the_judge`;
  `a_judge_off_this_machine_is_refused_unless_the_operator_says_so`;
  `a_new_audit_log_is_its_owners_alone`; and the permissions checked in
  `tests/file_copy.rs`.
- Issue 1 was also seen in a run of the daemon before the fix: given a
  limit of 40 descriptors and 60 silent connections it exited, and with
  `--max-connections 2` it held 5 silent connections.
- Issue 4: before the fix, the reader given a link to a file that never
  ends grew to 2 GB in 14 seconds and was then ended by the system.
- **Not shown by a run:** the effect of issue 2 across two accounts (the
  inheritance is shown by the test, the rest follows from what holding a
  terminal allows); the race of issue 3; for issue 5, the password on the
  wire (the test is on the settings a jump host is given); that
  `--max-connections` could be passed by connections logging in at the
  same moment, and the instant in which a terminal could still be
  inherited on Linux (both corrected from reading, without a test).
- Two tests need root and are not part of an ordinary run:
  `as_root_giving_a_link_does_not_give_what_it_points_to` (issue 3) and
  the existing test of the change of identity. Both were run as root on
  Linux, on the fixed code, and pass. The first was not run on the code
  before the fix.
- `a_connection_whose_task_panics_leaves_the_table` tests the new code;
  that the entry stayed before the fix comes from reading.
- No test covers the line that is no longer written to the log (issue 4).
- The two versions were run against each other on Linux, with these fixes
  in 0.8.0: the `qssh` and `qscp` programs of 0.7.1 against the server code
  of 0.8.0, and those of 0.8.0 against the server code of 0.7.1 (commands,
  git and rsync over `qssh`; files and directories with `qscp`). The server
  was the library's, started by the tests, and not the `qsshd` program.
  Sessions at a keyboard, forwarding and the agent were not tried between
  the two versions.

## Credit

Found by Paraxiom during an internal review of the code (2026-12-11).
