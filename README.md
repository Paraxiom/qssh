# qssh

**A post-quantum secure shell written in Rust, with its own protocol.**

qssh is a secure shell, file copy and key agent written from scratch in
Rust around post-quantum primitives: ML-KEM-1024 key exchange and Falcon-512
authentication of both the server and the user. It replaces the SSH
toolchain when both ends run qssh: it speaks its own protocol by design,
shares no code with OpenSSH, and does not interoperate with OpenSSH peers.
The protocol code does not use OpenSSL, but the crate depends on it on Linux
(see "Dependencies" below).

---

## Security notice (2026-12-03): upgrade to 0.7.0

**qssh 0.6.0 has defects found by running it on real servers.** Its server
wrote what a client typed in a shell, passwords included, to the system
log. Restrictions on a key in `authorized_keys` (`command=`, `from=`,
`no-pty` and the others) were read and not enforced: a restricted key had
full access. Two connections of one account shared one entry in the
server, so the end of one disturbed the other. 0.7.0 (protocol 0.5) fixes
these. It also gives a command its input and its two outputs, makes file
copy work for every account, carries forwarded connections whole, and can
be called the way ssh is, so `git` and `rsync` run over it. It does not
interoperate with 0.6.0: upgrade servers and clients together. On a 0.6.0
server that cannot be upgraded at once, set
`RUST_LOG=info,qssh::shell_handler_thread=warn` in `/etc/qssh/qsshd.env`
and restart it. Details: [CHANGELOG.md](CHANGELOG.md).

**0.7.1 (2026-12-03, same protocol) fixes a defect of 0.7.0 on Linux
servers:** a shell session fed from a pipe (`echo command | qssh host`)
could stay open after its input had ended. It is not a security defect.
0.7.1 and 0.7.0 work with each other; upgrade the servers.

**0.8.2 (same protocol) moves the SPHINCS+ signatures to `slh-dsa` 0.2.0.**
It is not a security fix. Key files and signatures are the same as in
0.8.1, and signing is faster. Details: [CHANGELOG.md](CHANGELOG.md).

**0.8.3 (same protocol) takes ML-KEM from `paraxiom-pqc` 0.3.3**, the
library's supported line. It fixes nothing in qssh; key files are unchanged.

**0.8.4 (same protocol) takes `paraxiom-pqc` 0.3.4**, and makes the optional
`hybrid-kex` feature build again. Nothing changes in a default build.

**0.8.5 (same protocol): a command does not outlive its client.** A command
that neither read nor wrote (`nc` behind git's `ProxyCommand`) kept running on
the server after its client went away; `qsshd` now ends it with its process
group. Key files are unchanged.

**0.8.1 (same protocol) corrects three things that 0.8.0 left:** `qssh-add`
could not add a key that `qssh-keygen` wrote, so the agent held no key; a
file copied to a server with `qscp` arrived under a name that could be
predicted; and `qssh-agent -s` could give the shell the name of a socket
that was not the agent's. Details: [CHANGELOG.md](CHANGELOG.md).

**0.8.0 (2026-12-11, same protocol) takes the C code out of what qssh is
built from:** the two compression libraries and, on Linux, OpenSSL. Four
things change for those who used them: an https address needs a build made
with `--features https`; the `qkd` feature reads PEM files and no longer a
PKCS#12 file; SFTP listings give times in UTC; building needs Rust 1.87 or
later (1.89 with `https`). It also corrects security defects that 0.7.1
has too, on servers and on clients; one of the fixes refuses an
`authorized_keys` file that others may write, or whose directory they may
write: see the notice below.
Details: [CHANGELOG.md](CHANGELOG.md).

## Security notice (2026-12-11): upgrade to 0.8.0

**qssh 0.7.1 and earlier have security defects, in the server and in the
client programs.** Anyone who can reach the port of a qsshd can end the
daemon and its sessions without logging in; on a daemon that serves several
accounts, a session's terminal was inherited by the processes of other
accounts; and a daemon running as root could be led, through agent
forwarding, to give an account a file that is not its own. 0.8.0 (same
protocol) fixes these and others. Before upgrading a server, make sure
that no `authorized_keys` file, no directory that holds one and no home
directory can be written by its group or by others: 0.8.0 then refuses the
file. Details:
[SECURITY-ADVISORY-0.8.0.md](SECURITY-ADVISORY-0.8.0.md),
[CHANGELOG.md](CHANGELOG.md). What 0.8.0 does not fix is listed in
[SECURITY.md](SECURITY.md).

## Security notice (2026-10-15): upgrade to 0.6.0

**qssh 0.5.0 and earlier have critical security defects.** Certificate login
(0.4.0 to 0.5.0) accepted certificates from any certificate authority, so
anyone who could reach qsshd could log in under any name; no release before
0.6.0 authenticated the server, so an attacker on the path could pose as
it; and every session ran with the daemon's identity, root in the packaged
service. 0.6.0 (protocol 0.3) fixes these and removes a key exchange
downgrade. It does not interoperate with 0.5.x: upgrade servers and clients
together, create the server's host key, and pin it on clients. Details:
[SECURITY-ADVISORY-0.6.0.md](SECURITY-ADVISORY-0.6.0.md),
[CHANGELOG.md](CHANGELOG.md).

## Security notice (2026-09-13)

**Every release before 0.4.2 defaults to a key exchange that provides no
confidentiality.** The `FalconSignedShares` exchange authenticates the peers,
but derives the session key from values sent in cleartext, so a passive
observer can reconstruct it. An ML-KEM exchange existed in the code, but the
client hardcoded the default algorithm and never selected it. Found
2026-07-15, fixed on `main` 2026-07-16 (PR #5), released as **0.4.2** on
2026-09-13: ML-KEM-1024 is the default and the configured algorithm is
honoured. Earlier crates.io versions are yanked; the v0.4.1 release, the
Homebrew formula and the APT package built from the June tag are superseded.
Upgrade, and treat any session made under an earlier default configuration as
having had no confidentiality against a passive attacker. Details in
[CHANGELOG.md](CHANGELOG.md) and [SECURITY.md](SECURITY.md).

**0.5.0 (protocol 0.2) rewrote the in-band rekey.** Before it, the hourly
rotation raced the data reader and switched both keys at once, which killed
busy tunnels at every rotation, and derived the new keys from cleartext
shares. Rotation now uses a fresh ML-KEM-1024 encapsulation, a two-phase
key switch and a single reader; both ends must run 0.5.0.

## What It Does

| Capability | Detail |
|---|---|
| **Key exchange** | ML-KEM-1024 (NIST FIPS 203); ML-KEM-768 as the only fallback |
| **Server authentication** | Persistent Falcon-512 host key (FN-DSA, pre-standard `fn-dsa` crate) signing the handshake transcript; pinned in `~/.qssh/known_hosts` (since 0.6.0) |
| **User authentication** | Falcon-512 keys, and Falcon-512-signed certificates from CA keys the server lists |
| **Encryption** | AES-256-GCM, one key per direction |
| **Tests** | Library unit tests and integration tests (`cargo test`), run in CI |
| **Lean 4** | 71 lemmas on parameter and structural conformance, zero sorries, Mathlib v4.27.0. Not proofs of protocol security. |
| **Patents** | None. Patent-free by design. |
| **Dependencies** | Rust code, no OpenSSH fork. On Linux and macOS, no crate qssh is built from compiles C or wraps a C library, under any feature set: `scripts/check-zero-c.sh` looks for the known ones by name and CI runs it. Compression is in Rust (`flate2` on `miniz_oxide`, `ruzstd`, `lz4_flex`). The default build has no TLS library at all: the web requests in its code (the guard's judge, and a client for a random number endpoint that no program calls) are plain http, and an https address is refused with a message that says so. The optional `https` feature, which `qkd` turns on, adds TLS in Rust: `rustls` with the `rustls-rustcrypto` provider, a pre-release whose authors write that it is not for production. The binaries still link the operating system's own libraries, as every Rust program does: its C library, and on macOS two system frameworks that the `whoami` crate calls. Needs Rust 1.87 or later, 1.89 with the `https` feature. |
| **Other harnesses** | Kani and Verus harnesses exist in `kani-proofs/` and `verus-proofs/`; they are not run in CI and no claim rests on them. |

## Where qssh Stands

OpenSSH ships a hybrid post-quantum key exchange by default: `sntrup761x25519`
since 9.0 (2022) and `mlkem768x25519` since 10.0 (2025). qssh differs from it
in three ways:

- **Post-quantum authentication.** Falcon-512 host and user keys, which
  OpenSSH does not ship yet. (Before 0.6.0 the host key was not used: see
  the notice above.)
- **A single Rust codebase.** No OpenSSH code, no GSSAPI, and no OpenSSL
  in the protocol path (on Linux the crate depends on OpenSSL through the
  HTTP client used for QRNG and QKD; see "Dependencies"). Vulnerability classes that live in the
  OpenSSH and GSSAPI code paths (for example the
  OpenSSH GSSAPI pre-authentication crash CVE-2026-3497) do not exist here by
  construction. That says nothing about qssh's own bugs: see the notices
  above for the ones we found and fixed.
- **Its own protocol, by design.** Both ends run qssh. There is no
  interoperability with OpenSSH peers and none was ever intended.

What qssh does not have yet is an external security audit.

## What Is Verified, and What Is Not

| Layer | Status |
|---|---|
| Parameter and structure conformance (key and ciphertext sizes, framing, encodings) | 71 Lean 4 lemmas, `lake build` reproduces them with zero sorries |
| Panic freedom, functional correctness | Kani and Verus harnesses in the repository; not run in CI; unverified as of this release |
| In-band rekey | Regression-tested under full-duplex load with rotations from both sides (`tests/rekey_transport.rs`); not formally modelled. |
| Protocol security (handshake, key derivation) | Not verified. No symbolic or computational model of the qssh handshake exists. The July 2026 default key exchange bug and the October 2026 authentication defects were found by inspection, not by a proof. The Lean and Verus KDF lemmas describe the protocol 0.2 salt (client and server randoms); the protocol 0.3 handshake salts with the session ID instead, and those lemmas were not updated or re-run for 0.6.0. |

The Lean development is on Zenodo: [DOI 10.5281/zenodo.18663125](https://doi.org/10.5281/zenodo.18663125)

## Related Work

qssh is part of the Paraxiom post-quantum infrastructure stack:

| Project | Description | Lean 4 lemmas (build-reproduced, 2026-09-07) |
|---|---|---|
| [qssl](https://github.com/Paraxiom/qssl) | PQ TLS, 12 cipher suites | 100 |
| [PQTG](https://github.com/Paraxiom/pq-transport-gateway) | PQ transport gateway for QKD key delivery (ETSI GS QKD 014) | 111 |
| [QuantumHarmony](https://github.com/Paraxiom/quantum-harmony-node-public) | PQ L1 blockchain, live testnet | 142 |

The counts above are what `lake build` reproduces today. Earlier published
portfolio totals were never reproduced by a build and have been withdrawn.

## Install

### macOS / Linux (Homebrew)

```bash
brew tap paraxiom/tap
brew trust paraxiom/tap     # one-time: clears Homebrew's third-party-tap check
brew install qssh
```

Builds from source (Homebrew pulls in the Rust toolchain automatically). Works
on macOS and on Linux via Homebrew — including ARM, where the `.deb` below is
not yet published.

### Debian / Ubuntu (APT)

```bash
curl -fsSL https://paraxiom.github.io/apt/paraxiom.gpg | sudo tee /usr/share/keyrings/paraxiom.gpg >/dev/null
echo "deb [signed-by=/usr/share/keyrings/paraxiom.gpg] https://paraxiom.github.io/apt stable main" \
  | sudo tee /etc/apt/sources.list.d/paraxiom.list
sudo apt-get update
sudo apt-get install qssh
```

This installs the `qssh` client, the `qsshd` daemon and the supporting tools,
plus a systemd service for `qsshd`:

```bash
sudoedit /etc/qssh/qsshd.env     # set listen address / port
sudo systemctl start qsshd       # generates a Falcon-512 host key on first start
journalctl -u qsshd | grep -A4 fingerprint   # give this to your users
```

Clients check the server's host key against `~/.qssh/known_hosts`. On the
first connection `qssh` shows the fingerprint and asks; compare it with the
one the administrator gave you. A changed host key is always refused.

### Standalone `.deb`

Download the `.deb` from [Releases](https://github.com/Paraxiom/qssh/releases) and:

```bash
sudo apt install ./qssh_*.deb
```

Building the package yourself and the APT-repo setup are documented in
[docs/PACKAGING.md](docs/PACKAGING.md) and [docs/APT-REPO.md](docs/APT-REPO.md).

## Releases

Pre-built binaries are available under [Releases](https://github.com/Paraxiom/qssh/releases).

## Licence

Two regimes, at the recipient's choice: **GPL-3.0-only** (the default,
reciprocal) or a **Paraxiom commercial licence** for products that cannot
carry the GPL. See [LICENSE.md](LICENSE.md).

**We choose collaboration over extraction.** If you're working on post-quantum
infrastructure — whether in research, government, defence, or industry — write
to **sylvain@paraxiom.org** with a brief description of your work. That door
opens when you knock.

## Citation

```bibtex
@misc{cormier2025qssh,
  author    = {Cormier, Sylvain},
  title     = {qssh: a post-quantum secure shell in Rust},
  year      = {2025},
  publisher = {Paraxiom Technologies Inc.},
  url       = {https://github.com/Paraxiom/qssh}
}
```

## Contact

**Sylvain Cormier**
Paraxiom Technologies Inc. — Montreal
sylvain@paraxiom.org | [paraxiom.org](https://paraxiom.org)
