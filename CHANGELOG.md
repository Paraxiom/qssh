# Changelog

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
