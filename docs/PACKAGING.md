# Packaging QSSH for Linux (.deb)

QSSH ships a Debian/Ubuntu package built with
[`cargo-deb`](https://github.com/kornelski/cargo-deb) directly from the
`[package.metadata.deb]` section of `Cargo.toml`. No hand-maintained `debian/`
tree is required.

## What's in the package

| Path | Contents |
|------|----------|
| `/usr/bin/qssh`, `qsshd`, `qscp`, `qssh-keygen`, `qssh-passwd`, `qssh-agent`, `qssh-sign`, `qssh-add`, `qssh-node` | the 9 binaries |
| `/etc/qssh/qsshd.config` | production config (conffile) |
| `/etc/qssh/qsshd.env` | systemd runtime options — listen address, extra flags (conffile) |
| `/lib/systemd/system/qsshd.service` | systemd unit for the daemon |
| `/usr/share/doc/qssh/` | README + this file |

`depends = "$auto"` lets cargo-deb compute the shared-library dependencies from
the compiled binaries (`libc6` and `libgcc-s1`; no `libssl` since qssh stopped linking OpenSSL) — no manual dependency list to
keep in sync.

## Build it

> **Must be built on Linux** (or for a Linux cross-target). Building on macOS
> would produce Mach-O binaries inside the `.deb`. Use a Debian/Ubuntu host, a
> container, or the CI workflow below.

```bash
# one-time
cargo install cargo-deb

# build (compiles --release, then packages)
cargo deb            # or: make deb

# output:
#   target/debian/qssh_0.4.0-1_amd64.deb
```

Cross-build for amd64 from another Linux arch:

```bash
rustup target add x86_64-unknown-linux-gnu
cargo deb --target x86_64-unknown-linux-gnu   # or: make deb-cross TARGET=x86_64-unknown-linux-gnu
```

## Install & run

```bash
sudo apt install ./qssh_0.4.0-1_amd64.deb

# the service is ENABLED on install but NOT started, so you can review config first.
sudoedit /etc/qssh/qsshd.env       # set listen address / port
sudo systemctl start qsshd         # generates a Falcon-512 host key on first start
systemctl status qsshd
journalctl -u qsshd -f
```

The unit's `ExecStartPre` runs `qsshd --generate-keys` on the first start if
`/etc/qssh/host_key` does not exist yet, analogous to OpenSSH host-key
generation. Since 0.6.0 this key is the server's identity: every handshake is
signed with it and clients pin it in `~/.qssh/known_hosts`. The fingerprint is
printed in the journal (`journalctl -u qsshd`) and in `/etc/qssh/host_key.pub`;
give it to users out of band. `qsshd --generate-keys` never replaces an
existing key.

User keys go in each account's `~/.qssh/authorized_keys` (then
`~/.ssh/authorized_keys`), under the home directory the user database gives.
`/etc/qssh/authorized_keys` (`--authorized-keys`) is read but not used for
logins (known limitation).

## Notes

- The daemon runs as **root** (like `sshd`) because it starts sessions for
  other users; `DynamicUser`/`ProtectHome` are intentionally not set. Since
  0.6.0 each shell and command runs with the uid, gid and groups of the account
  that logged in, and only local accounts can log in. SFTP runs inside qsshd,
  so a root qsshd serves SFTP (and `qscp`) only to `root` logins; other
  accounts get a refusal.
- `qsshd.config` and `qsshd.env` are registered as **conffiles**, so your edits
  survive package upgrades.
- To produce an `.rpm` as well, add `cargo-generate-rpm` and a
  `[package.metadata.generate-rpm]` section — not configured yet.
