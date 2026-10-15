# Security advisory: qssh 0.5.0 and earlier

**Fixed in:** qssh 0.6.0 (protocol 0.3), 2026-10-15
**Affected:** qssh 0.5.0 and earlier releases (crates.io crate, `.deb`
package, Homebrew formula and binaries built from them); ranges per issue
below
**Severity:** critical (issue 1), high (issues 2 and 3), medium (issue 4)

## Summary

A source review of qssh 0.5.0, made on 2026-10-14 to produce a
cryptography bill of materials (CBOM), found that a qsshd server could be
logged into without a registered key, that clients never authenticated the
server, and that every session ran with the server's own identity, which
is root in the packaged service. Together, anyone who could reach a qsshd
0.4.0 to 0.5.0 could log in under any name, with the daemon's privileges.
qssh 0.6.0 fixes all four issues below. Upgrade both servers and clients.

This review is our own. qssh has not had an external security audit, and
its handshake has not been formally modelled or verified.

## Issues

### 1. Certificate login accepted any certificate authority (critical)

*Affected: 0.4.0 to 0.5.0* (certificate login was added in 0.4.0).

qsshd accepted a user certificate whatever authority had signed it: the
validator trusted no CA, and the server treated its "untrusted CA" result as
a success. A certificate with an empty principal list was also accepted for
every user name. Anyone who could connect to qsshd could create their own
CA, issue themselves a certificate, and log in as any account, with no key
registered on the server and no password.

*Fix:* qsshd accepts certificates only from CA public keys the administrator
lists with `--trusted-user-ca-keys`; without that option certificate login
is off. The CA signature is checked against the configured key, the login
name must be a listed principal, and an empty list matches nobody.

### 2. The server was never authenticated (high)

*Affected: every release up to and including 0.5.0.*

qsshd loaded its host key but did not use it: each connection used fresh,
unsigned keys, the client checked nothing about the server, and the
`known_hosts` code was never called. The session ID covered only the two
random values, so a client's login signature was not bound to the key
exchange. An active attacker on the network path could pose as any qsshd,
read the session (including passwords sent with `-P`), and relay a client's
key login to the real server.

*Fix:* protocol 0.3. The server presents a persistent Falcon-512 host key
and signs the session ID, which now hashes the complete handshake
transcript and the ML-KEM shared secret. The client verifies that signature
and checks the key against `~/.qssh/known_hosts` before it sends a password
or a signature. A changed or revoked host key is always refused; an unknown
one is refused, asked about on the terminal, or pinned on first use,
according to `--strict-host-key-checking` (`yes`, `ask`, `accept-new`).
User signatures now cover the session ID and the login name.

### 3. Every session ran with the daemon's identity (high)

*Affected: every release up to and including 0.5.0.*

qsshd started shells and commands without changing user, group or groups,
and served SFTP from inside the daemon. Every login, under any name, ran
with qsshd's own identity. The packaged systemd service runs qsshd as root,
so on a packaged install every login (including one obtained through
issue 1) had root privileges, and SFTP could read and write any file. (As
shipped, the packaged service could not start until the administrator
created a host key with `qsshd --generate-keys`: its start-up step ran
qssh-keygen, whose format qsshd rejects, and under the unit's
`ProtectSystem=full` it could not write to `/etc` at all. This was found by
reading the unit, not by running it; it is fixed in 0.6.0. Where the service
did run, it ran as root.)
The login name sent by the client was also joined into a file path without
checks when looking up `authorized_keys`.

*Fix:* only local accounts can log in, and login names are validated before
use. When qsshd runs as root, each shell and command runs with the uid, gid
and supplementary groups of the account that logged in; a qsshd that is not
root serves only its own account and refuses other names. Because SFTP runs
inside qsshd, a root qsshd now refuses SFTP (and therefore `qscp`) for
accounts other than root. The switch of identity in the child process was
reviewed and is covered by a test that needs root; that test was not run
for this release (see "What was tested").

### 4. Downgrade to a key exchange without confidentiality (medium)

*Affected: 0.4.2 to 0.5.0.* Releases before 0.4.2 used this exchange by
default; see GHSA-66xq-97p6-gr6h.

Clients still offered `FalconSignedShares`, which derives the session key
from values sent in cleartext, and the server fell back to it. Neither hello
was authenticated, so an attacker on the path could remove the ML-KEM
options and bring back the condition described in GHSA-66xq-97p6-gr6h.

*Fix:* neither side offers, selects or accepts `FalconSignedShares`; the
server has no fallback; and since protocol 0.3 the server's signature covers
the whole negotiation, so a modified offer is detected.

## Impact

- A qsshd 0.4.0 to 0.5.0 that someone could reach over the network should
  be treated as possibly accessed by anyone, as any account, with the
  daemon's privileges (root for the packaged service). Review it as you
  would a host exposed to an unauthenticated remote root login.
- Sessions made with any qssh release up to 0.5.0 over a network an
  attacker could control may have been intercepted, including passwords
  typed with `-P`.

## Who is affected

Anyone running qsshd 0.5.0 or earlier, and anyone connecting with qssh,
qscp or qssh-node 0.5.0 or earlier. Library users of the `qssh` crate are
affected if they use `ServerHandshake`, `ClientHandshake`, `QsshServer` or
`QsshClient`.

## What to do

1. Stop qsshd 0.5.0 and earlier, or block its port, until it is upgraded.
2. Upgrade servers and clients to 0.6.0 together: protocol 0.3 does not
   interoperate with 0.5.x in either direction. A 0.6.0 qsshd refuses 0.5.x
   clients at the version check; a 0.6.0 client stops with a
   deserialization error against a 0.5.x server. Neither falls back.
3. On each server, create the host key once
   (`qsshd --generate-keys --host-key /etc/qssh/host_key`; the packaged
   unit does it on first start), and give its fingerprint to users through a
   channel you trust. Never answer "yes" to an unknown host key without
   comparing the fingerprint. If `/etc/qssh/host_key` holds a key
   qsshd cannot load (for example one made with qssh-keygen), the 0.6.0 unit
   moves it to `/etc/qssh/host_key.pre-0.6.0` and generates a new key. On
   other installs, move such a file aside yourself first:
   `qsshd --generate-keys` never overwrites an existing file. The 0.6.0 unit
   was not run under systemd for this release.
4. For unattended clients (qssh-node under a service manager has no
   terminal to ask on), add the server's line to `~/.qssh/known_hosts`
   before the first connection; qsshd prints it when it generates the key.
5. If you use certificate login, list your CA keys with
   `--trusted-user-ca-keys` and reissue every user certificate from them.
   Certificates issued before 0.6.0 may come from a CA you do not control
   (issue 1), and those with more than one extension (the default for user
   certificates) were signed over the extensions in an unspecified order and
   will usually fail verification in 0.6.0.
   Login names are now restricted to `[A-Za-z0-9._-]`: qualified directory
   names such as `user@domain` cannot log in.
6. Docker: in 0.6.0 every login name must be a local account. The
   container entrypoint now creates a local account for each valid name in
   `/etc/qssh/authorized_keys` at every start, and routes a key to an
   account only on an exact name match. Per-user `authorized_keys` files
   written by older entrypoints (which matched names as substrings) persist
   on the `/home` volume: check them. If you use your own entrypoint, create
   the accounts yourself.
7. If a reachable qsshd 0.4.0 to 0.5.0 ran on a host, check that host for
   unexpected changes, and rotate passwords that were typed into qssh.

Whether the 0.5.0 and earlier crates are yanked from crates.io is decided
separately and will be announced in SECURITY.md.

## What was tested

- New regression tests in 0.6.0: `tests/cert_auth.rs` (forged CA, no CA
  configured, copied CA fingerprint, empty and other principals, stolen
  certificate, and a valid certificate as a control),
  `tests/kex_downgrade.rs`, `tests/host_key_pinning.rs` (a server with
  another host key; a relay that edits the key exchange offer or the client
  random, with a pass-through relay as a control; the unknown-host policies)
  and `tests/session_identity.rs` (commands run with the account's uid and
  home; an unknown name is refused; a non-root qsshd refuses a login as root
  with valid root credentials).
- Adapted to the 0.5.0 API, the host key, relay, session identity and
  login-name tests fail on 0.5.0: the client logs in to the impostor and
  through the modified relay, the login as root succeeds and its commands
  run as the daemon's uid, and `../victim` reads another directory's
  `authorized_keys`.
- The change of identity from root to another account in the child process
  needs root; its test is marked ignored and was not run for this release.
  The same holds for giving the terminal to the account (group `tty`, mode
  0620); only the lookup of the `tty` group was tested.
- Interoperability between 0.5.0 and 0.6.0 binaries was checked locally in
  both directions (both refuse).

## Known remaining issues

The same review found other, lower-severity issues that 0.6.0 does not fix.
They are listed in SECURITY.md under "Known issues, not fixed in 0.6.0".

## Credit

Found by Paraxiom during an internal review (CBOM, 2026-10-14).
