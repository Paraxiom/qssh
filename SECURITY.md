# Security policy

## Supported versions

| Version | Status |
|---|---|
| 0.6.0 and later | supported |
| 0.5.0 and earlier | not supported: certificate login trusts any CA, the server is not authenticated, sessions run as the daemon. Upgrade (see [SECURITY-ADVISORY-0.6.0.md](SECURITY-ADVISORY-0.6.0.md)). |
| 0.4.1 and earlier | also: the default key exchange has no confidentiality |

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

Sessions established under the pre-0.4.2 default should be treated as having
had no confidentiality against a passive attacker. Client authentication
(the user's signature) was not affected by that defect, but no release
before 0.6.0 authenticated the server, so sessions could also be
intercepted by an active attacker.

## Known issues, not fixed in 0.6.0

Found in the same 2026-10-14 review, lower severity, open:

- `qsshd --authorized-keys` and `/etc/qssh/qsshd.config` are read or
  installed but not used; `authorized_keys` options (`from=`, `command=`)
  are parsed and ignored.
- The library still exports insecure, unused constructions (`QuantumKem`,
  `QuantumCipher`, the quantum-native transport and P2P mode); no binary
  uses them.
- The `qkd` feature (off by default) cannot complete a handshake and puts
  key bytes on the wire.
- The vault's "signatures" are keyed SHA3-256 MACs, its Argon2id salt is a
  constant, and unsalted SHA3-256 password hashes are still accepted.
- Hardening: no per-key frame limit for AES-GCM with random nonces (only the
  client rekeys, on a timer), ML-KEM keys are decoded without the FIPS 203
  input checks, session and identity keys are not zeroized, and identity key
  files are not encrypted.
- The optional `https` feature (which `qkd` turns on) does its TLS with
  rustls and the rustls-rustcrypto provider: all Rust, and a pre-release
  whose authors write that it is not for production. The default build has
  no TLS library and makes plain http requests only; the qssh protocol
  itself never used TLS.
