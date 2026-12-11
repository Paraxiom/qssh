//! Local accounts: the identity a server session runs with.
//!
//! Before 0.6.0, qsshd started shells and commands, and served SFTP, with
//! its own identity: root in the packaged service. A login as any account
//! therefore ran as root. Now every login must name a local account (looked
//! up in the system user database), and every process started for the
//! session runs with that account's uid, gid and supplementary groups.
//!
//! qsshd can only start a session for another account when it runs as
//! root. A qsshd that runs as an ordinary user serves that user only and
//! refuses every other login name at the session start.

use crate::{QsshError, Result};
use std::ffi::{CStr, CString};
use std::path::PathBuf;

/// PATH for sessions that switch to another account (the daemon's own PATH
/// is not handed to other users).
const DEFAULT_PATH_USER: &str = "/usr/local/bin:/usr/bin:/bin";
const DEFAULT_PATH_ROOT: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// A local account, as the system user database describes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    pub name: String,
    pub uid: libc::uid_t,
    pub gid: libc::gid_t,
    pub home: PathBuf,
    pub shell: PathBuf,
    /// Supplementary groups (from the group database, primary group first).
    pub groups: Vec<libc::gid_t>,
}

/// How a session for an account is started by this process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionIdentity {
    /// The daemon already runs as this account: nothing to switch.
    AlreadyThisAccount,
    /// The daemon runs as root: switch to the account in each child process.
    SwitchFromRoot,
}

/// Whether a login name is acceptable at all, before any lookup: 1 to 64
/// characters from `[A-Za-z0-9._-]` (a trailing `$` is allowed, as for
/// machine accounts), not starting with `-` or `.`. In particular no `/`, so
/// a name can never reach outside a directory it is joined to.
pub fn is_valid_username(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 || bytes[0] == b'-' || bytes[0] == b'.' {
        return false;
    }
    let body = match bytes.last() {
        Some(b'$') => &bytes[..bytes.len() - 1],
        _ => bytes,
    };
    !body.is_empty()
        && body
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

impl Account {
    /// Look up a local account by name. Refuses names that are not valid
    /// login names and names the user database does not know.
    pub fn lookup(name: &str) -> Result<Account> {
        if !is_valid_username(name) {
            return Err(QsshError::Connection(format!("Invalid login name {:?}", name)));
        }
        let c_name = CString::new(name)
            .map_err(|_| QsshError::Connection(format!("Invalid login name {:?}", name)))?;

        let mut buf_len: usize = match unsafe { libc::sysconf(libc::_SC_GETPW_R_SIZE_MAX) } {
            n if n > 0 => n as usize,
            _ => 4096,
        };
        loop {
            let mut buf = vec![0 as libc::c_char; buf_len];
            let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
            let mut result: *mut libc::passwd = std::ptr::null_mut();
            let rc = unsafe {
                libc::getpwnam_r(
                    c_name.as_ptr(),
                    &mut pwd,
                    buf.as_mut_ptr(),
                    buf.len(),
                    &mut result,
                )
            };
            if rc == libc::ERANGE && buf_len < (1 << 20) {
                buf_len *= 2;
                continue;
            }
            if rc != 0 {
                return Err(QsshError::Connection(format!(
                    "Account lookup for {:?} failed: {}",
                    name,
                    std::io::Error::from_raw_os_error(rc)
                )));
            }
            if result.is_null() {
                return Err(QsshError::Connection(format!("{:?} is not a local account", name)));
            }
            let field = |p: *const libc::c_char| -> String {
                if p.is_null() {
                    String::new()
                } else {
                    unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned()
                }
            };
            let pw_name = field(pwd.pw_name);
            if pw_name != name {
                return Err(QsshError::Connection(format!(
                    "Account lookup for {:?} returned {:?}",
                    name, pw_name
                )));
            }
            let home = field(pwd.pw_dir);
            let shell = field(pwd.pw_shell);
            let groups = supplementary_groups(&c_name, pwd.pw_gid);
            return Ok(Account {
                name: pw_name,
                uid: pwd.pw_uid,
                gid: pwd.pw_gid,
                home: PathBuf::from(if home.is_empty() { "/".into() } else { home }),
                shell: PathBuf::from(if shell.is_empty() {
                    "/bin/sh".into()
                } else {
                    shell
                }),
                groups,
            });
        }
    }

    /// How this process can start a session for the account, or why it
    /// cannot: a daemon that is not root can only serve its own account.
    pub fn session_identity(&self) -> Result<SessionIdentity> {
        let euid = unsafe { libc::geteuid() };
        if euid == self.uid {
            Ok(SessionIdentity::AlreadyThisAccount)
        } else if euid == 0 {
            Ok(SessionIdentity::SwitchFromRoot)
        } else {
            Err(QsshError::Connection(format!(
                "qsshd runs as uid {} and cannot start a session for {} (uid {}); \
                 only root can serve other accounts",
                euid, self.name, self.uid
            )))
        }
    }

    /// Set up a command to run as this account: its identity (when the
    /// daemon is root), environment and working directory. Fails, and the
    /// command must not be run, when the daemon cannot act as the account.
    ///
    /// Register this after any other `pre_exec` hook that needs privileges.
    pub fn prepare_command(&self, cmd: &mut tokio::process::Command) -> Result<SessionIdentity> {
        let identity = self.session_identity()?;
        if identity == SessionIdentity::SwitchFromRoot {
            // A fresh environment: nothing of the daemon's leaks into it.
            cmd.env_clear();
            cmd.env(
                "PATH",
                if self.uid == 0 {
                    DEFAULT_PATH_ROOT
                } else {
                    DEFAULT_PATH_USER
                },
            );
            let (uid, gid, groups) = (self.uid, self.gid, self.groups.clone());
            // Only async-signal-safe system calls run between fork and exec.
            unsafe {
                cmd.pre_exec(move || drop_privileges(uid, gid, &groups));
            }
        }
        cmd.env("USER", &self.name);
        cmd.env("LOGNAME", &self.name);
        cmd.env("HOME", &self.home);
        cmd.env("SHELL", &self.shell);
        cmd.current_dir(if self.home.is_dir() {
            self.home.clone()
        } else {
            PathBuf::from("/")
        });
        Ok(identity)
    }

    /// Give a file the daemon created for this session (an agent socket,
    /// its directory) to the account. Nothing to do when the daemon already
    /// runs as the account.
    ///
    /// The file named, never what a link of that name points to: a daemon
    /// that runs as root must not be led to give away another file.
    pub fn give(&self, path: &std::path::Path) -> Result<()> {
        if self.session_identity()? == SessionIdentity::SwitchFromRoot {
            std::os::unix::fs::lchown(path, Some(self.uid), Some(self.gid))?;
        }
        Ok(())
    }

    /// Give the session's terminal to the account, as OpenSSH does: owner
    /// the account, group `tty`, mode 0620, so `write` and `wall` (setgid
    /// `tty`) can reach it and nobody else can. The account's primary group
    /// is not used: on macOS it is `staff` for every user, and on some Linux
    /// systems all users share `users`, so 0620 with it would let other users
    /// write to the terminal. Without a `tty` group the terminal is 0600.
    /// Nothing to do when the daemon already runs as the account.
    pub fn give_terminal(&self, tty: &std::path::Path) -> Result<()> {
        if self.session_identity()? != SessionIdentity::SwitchFromRoot {
            return Ok(());
        }
        let (gid, mode) = match tty_group() {
            Some(gid) => (gid, 0o620),
            None => (self.gid, 0o600),
        };
        std::os::unix::fs::chown(tty, Some(self.uid), Some(gid))?;
        std::fs::set_permissions(tty, std::os::unix::fs::PermissionsExt::from_mode(mode))?;
        Ok(())
    }
}

/// The gid of the `tty` group, if the group database has one.
pub(crate) fn tty_group() -> Option<libc::gid_t> {
    let name = CString::new("tty").ok()?;
    let mut buf_len: usize = match unsafe { libc::sysconf(libc::_SC_GETGR_R_SIZE_MAX) } {
        n if n > 0 => n as usize,
        _ => 4096,
    };
    loop {
        let mut buf = vec![0 as libc::c_char; buf_len];
        let mut grp: libc::group = unsafe { std::mem::zeroed() };
        let mut result: *mut libc::group = std::ptr::null_mut();
        let rc = unsafe {
            libc::getgrnam_r(name.as_ptr(), &mut grp, buf.as_mut_ptr(), buf.len(), &mut result)
        };
        if rc == libc::ERANGE && buf_len < (1 << 20) {
            buf_len *= 2;
            continue;
        }
        if rc != 0 || result.is_null() {
            return None;
        }
        return Some(grp.gr_gid);
    }
}

/// Supplementary groups of an account (primary group included).
fn supplementary_groups(name: &CStr, primary: libc::gid_t) -> Vec<libc::gid_t> {
    let mut ngroups: libc::c_int = 64;
    loop {
        let mut groups = vec![0 as libc::gid_t; ngroups as usize];
        let mut n = ngroups;
        #[cfg(target_os = "macos")]
        let rc = unsafe {
            libc::getgrouplist(
                name.as_ptr(),
                primary as libc::c_int,
                groups.as_mut_ptr() as *mut libc::c_int,
                &mut n,
            )
        };
        #[cfg(not(target_os = "macos"))]
        let rc = unsafe { libc::getgrouplist(name.as_ptr(), primary, groups.as_mut_ptr(), &mut n) };
        if rc >= 0 {
            groups.truncate(n.max(0) as usize);
            if !groups.contains(&primary) {
                groups.insert(0, primary);
            }
            return groups;
        }
        if ngroups >= 65536 {
            return vec![primary];
        }
        ngroups = if n > ngroups { n } else { ngroups * 2 };
    }
}

/// Become `uid`/`gid` with `groups`, for good: called in the child between
/// fork and exec. Fails if any step fails or if root could be regained.
fn drop_privileges(
    uid: libc::uid_t,
    gid: libc::gid_t,
    groups: &[libc::gid_t],
) -> std::io::Result<()> {
    unsafe {
        if libc::setgroups(groups.len() as _, groups.as_ptr()) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        if libc::setgid(gid) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        if libc::setuid(uid) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        if libc::getuid() != uid || libc::geteuid() != uid || libc::getgid() != gid {
            return Err(std::io::Error::from_raw_os_error(libc::EPERM));
        }
        if uid != 0 && libc::setuid(0) == 0 {
            return Err(std::io::Error::from_raw_os_error(libc::EPERM));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn login_names_that_could_escape_a_path_are_invalid() {
        for bad in [
            "", "..", ".", "../root", "a/b", "/etc", "-oops", ".hidden", "a b", "a\0b", "é",
            "a\nb",
        ] {
            assert!(!is_valid_username(bad), "{:?} accepted", bad);
        }
        for good in ["root", "alice", "bob.smith", "svc_qssh", "deploy-1", "HOST$"] {
            assert!(is_valid_username(good), "{:?} refused", good);
        }
        assert!(!is_valid_username(&"a".repeat(65)));
    }

    #[test]
    fn the_current_account_is_found_with_its_identity() {
        let me = Account::lookup(&whoami::username()).unwrap();
        assert_eq!(me.uid, unsafe { libc::getuid() });
        assert!(me.groups.contains(&me.gid));
        assert_eq!(
            me.session_identity().unwrap(),
            if unsafe { libc::geteuid() } == me.uid {
                SessionIdentity::AlreadyThisAccount
            } else {
                SessionIdentity::SwitchFromRoot
            }
        );
    }

    /// The terminal goes to the `tty` group, never to the account's primary
    /// group (shared by every user on macOS). macOS and the usual Linux
    /// distributions have a `tty` group that is not anyone's primary group.
    #[test]
    fn the_terminal_group_is_tty_not_the_primary_group() {
        let tty = tty_group().expect("this system has a tty group");
        let me = Account::lookup(&whoami::username()).unwrap();
        assert_ne!(tty, me.gid);
    }

    #[test]
    fn unknown_and_invalid_accounts_are_refused() {
        assert!(Account::lookup("qssh-no-such-account-7f3a").is_err());
        assert!(Account::lookup("../../etc").is_err());
        assert!(Account::lookup("").is_err());
    }

    /// Without root, a session for another account must be refused, not run
    /// with the daemon's identity (0.5.0 ran it as the daemon).
    #[test]
    fn a_non_root_daemon_refuses_other_accounts() {
        if unsafe { libc::geteuid() } == 0 {
            return; // as root the switch is allowed; covered by the root test
        }
        let root = Account::lookup("root").unwrap();
        assert!(root.session_identity().is_err());
        let mut cmd = tokio::process::Command::new("/usr/bin/id");
        assert!(root.prepare_command(&mut cmd).is_err());
    }

    /// Needs root (`sudo cargo test -- --ignored as_root`): what is given
    /// to an account is the file named, not the file a link of that name
    /// points to. (Until 0.8.0 `give` followed links.)
    #[test]
    #[ignore = "needs root"]
    fn as_root_giving_a_link_does_not_give_what_it_points_to() {
        use std::os::unix::fs::MetadataExt;
        assert_eq!(unsafe { libc::geteuid() }, 0, "run this test as root");
        let nobody = Account::lookup("nobody").unwrap();
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("roots-file");
        let link = dir.path().join("agent.0");
        std::fs::write(&target, "root's").unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();
        nobody.give(&link).unwrap();
        assert_eq!(std::fs::metadata(&target).unwrap().uid(), 0, "the link was followed");
        assert_eq!(std::fs::symlink_metadata(&link).unwrap().uid(), nobody.uid);
    }

    /// Needs root (`sudo cargo test -- --ignored as_root`): the child must
    /// end up with the account's ids.
    #[tokio::test]
    #[ignore = "needs root"]
    async fn as_root_the_child_runs_with_the_account_identity() {
        assert_eq!(unsafe { libc::geteuid() }, 0, "run this test as root");
        let nobody = Account::lookup("nobody").unwrap();
        let mut cmd = tokio::process::Command::new("/usr/bin/id");
        cmd.arg("-u");
        nobody.prepare_command(&mut cmd).unwrap();
        let out = cmd.output().await.unwrap();
        assert!(out.status.success());
        // macOS prints nobody's uid as -2.
        let printed: i64 = String::from_utf8_lossy(&out.stdout).trim().parse().unwrap();
        assert_eq!(printed as libc::uid_t, nobody.uid);
    }
}
