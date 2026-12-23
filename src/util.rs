use anyhow::{bail, Context, Result};
use std::collections::BTreeSet;
use std::env;
use std::io::IsTerminal;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

pub const HDIUTIL: &str = "/usr/bin/hdiutil";
pub const DISKUTIL: &str = "/usr/sbin/diskutil";
pub const SSH_AGENT: &str = "/usr/bin/ssh-agent";
pub const SSH_ADD: &str = "/usr/bin/ssh-add";
pub const SSH_KEYGEN: &str = "/usr/bin/ssh-keygen";
pub const PS: &str = "/bin/ps";
pub const CP: &str = "/bin/cp";
pub const FDESETUP: &str = "/usr/bin/fdesetup";
pub const LAUNCHCTL: &str = "/bin/launchctl";
pub const OSASCRIPT: &str = "/usr/bin/osascript";

const SAFE_PATH: &str = "/usr/bin:/bin:/usr/sbin:/sbin";

pub const MIN_TTL_SECS: u64 = 10;
pub const MAX_TTL_SECS: u64 = 8 * 3600;
pub const DEFAULT_TTL: &str = "10m";

pub struct Paths {
    pub home: PathBuf,
    pub ssh_dir: PathBuf,
    pub base: PathBuf,
    pub image: PathBuf,
    pub sock: PathBuf,
    pub state: PathBuf,
    pub config: PathBuf,
}

impl Paths {
    pub fn new() -> Result<Self> {
        let home = PathBuf::from(env::var_os("HOME").context("HOME is not set")?);
        if !home.is_absolute() {
            bail!("HOME must be an absolute path");
        }
        let base = home.join(".ssh-vault");
        Ok(Paths {
            ssh_dir: home.join(".ssh"),
            image: base.join("vault.sparsebundle"),
            sock: base.join("agent.sock"),
            state: base.join("state.json"),
            config: base.join("config.json"),
            base,
            home,
        })
    }

    pub fn ensure_base(&self) -> Result<()> {
        if !self.base.exists() {
            std::fs::create_dir_all(&self.base)?;
        }
        std::fs::set_permissions(&self.base, std::fs::Permissions::from_mode(0o700))?;
        Ok(())
    }
}

pub fn command(program: &str, p: &Paths) -> Command {
    let mut c = Command::new(program);
    c.env_clear()
        .env("PATH", SAFE_PATH)
        .env("HOME", &p.home)
        .env("LANG", "en_US.UTF-8");
    if let Some(t) = env::var_os("TERM") {
        c.env("TERM", t);
    }
    c
}

/// Like `Command::output`, but kills the child and returns `None` if it outlives `limit`.
pub fn output_timeout(c: &mut Command, limit: std::time::Duration) -> Option<std::process::Output> {
    use std::process::Stdio;
    let mut child = c
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .ok()?;
    let deadline = std::time::Instant::now() + limit;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return child.wait_with_output().ok(),
            Ok(None) if std::time::Instant::now() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn require_tty(action: &str) -> Result<()> {
    #[cfg(debug_assertions)]
    if env::var_os("SSH_VAULT_ALLOW_NO_TTY").is_some() {
        return Ok(());
    }
    if !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
        bail!("`{action}` must be run from an interactive terminal (it prompts for secrets)");
    }
    Ok(())
}

pub fn parse_duration(s: &str) -> Result<u64> {
    let s = s.trim();
    let (num, mult) = match s.chars().last() {
        Some('s') => (&s[..s.len() - 1], 1),
        Some('m') => (&s[..s.len() - 1], 60),
        Some('h') => (&s[..s.len() - 1], 3600),
        Some(c) if c.is_ascii_digit() => (s, 1),
        _ => bail!("invalid duration {s:?} (examples: 90s, 10m, 1h)"),
    };
    let n: u64 = num
        .parse()
        .with_context(|| format!("invalid duration {s:?} (examples: 90s, 10m, 1h)"))?;
    let secs = n.saturating_mul(mult);
    if !(MIN_TTL_SECS..=MAX_TTL_SECS).contains(&secs) {
        bail!("duration must be between {MIN_TTL_SECS}s and 8h");
    }
    Ok(secs)
}

pub fn fmt_duration(secs: u64) -> String {
    let (h, m, s) = (secs / 3600, (secs % 3600) / 60, secs % 60);
    match (h, m) {
        (0, 0) => format!("{s}s"),
        (0, _) => format!("{m}m {s:02}s"),
        _ => format!("{h}h {m:02}m"),
    }
}

pub fn proc_comm(pid: u32) -> Option<String> {
    let out = Command::new(PS)
        .args(["-p", &pid.to_string(), "-o", "comm="])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (!s.is_empty()).then_some(s)
}

pub fn proc_is(pid: u32, name: &str) -> bool {
    proc_comm(pid).is_some_and(|c| c.rsplit('/').next() == Some(name))
}

pub fn terminate(pid: u32, name: &str) -> bool {
    if !proc_is(pid, name) {
        return false;
    }
    unsafe { libc::kill(pid as i32, libc::SIGTERM) };
    for _ in 0..30 {
        if !proc_is(pid, name) {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    unsafe { libc::kill(pid as i32, libc::SIGKILL) };
    true
}

pub fn detach_session(c: &mut Command) {
    use std::os::unix::process::CommandExt;
    unsafe {
        c.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }
}

pub fn looks_like_private_key(path: &Path) -> bool {
    use std::io::Read;
    let mut buf = [0u8; 64];
    let Ok(mut f) = std::fs::File::open(path) else { return false };
    let n = f.read(&mut buf).unwrap_or(0);
    let s = String::from_utf8_lossy(&buf[..n]);
    s.starts_with("-----BEGIN") && s.contains("PRIVATE KEY") || s.starts_with("openssh-key-v1")
}

pub fn discover_keys(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir)
        .map(|rd| {
            rd.flatten()
                .filter(|e| std::fs::metadata(e.path()).map(|m| m.is_file()).unwrap_or(false))
                .filter(|e| looks_like_private_key(&e.path()))
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .filter(|n| !n.starts_with('.') && !n.ends_with(".pub"))
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    v
}

/// Every ssh-agent socket we can find for this user, except the vault's own.
pub fn agent_sockets(p: &Paths) -> BTreeSet<PathBuf> {
    let mut socks = BTreeSet::new();
    if let Some(v) = env::var_os("SSH_AUTH_SOCK") {
        socks.insert(PathBuf::from(v));
    }
    if let Ok(o) = command(LAUNCHCTL, p).args(["getenv", "SSH_AUTH_SOCK"]).output() {
        let s = String::from_utf8_lossy(&o.stdout).trim().to_string();
        if o.status.success() && !s.is_empty() {
            socks.insert(PathBuf::from(s));
        }
    }
    if let Ok(rd) = std::fs::read_dir("/var/run") {
        for e in rd.flatten() {
            if e.file_name().to_string_lossy().starts_with("com.apple.launchd.") {
                let l = e.path().join("Listeners");
                if std::fs::symlink_metadata(&l).is_ok() {
                    socks.insert(l);
                }
            }
        }
    }
    if let Ok(rd) = std::fs::read_dir(p.ssh_dir.join("agent")) {
        for e in rd.flatten() {
            if e.file_type().map(|t| t.is_socket()).unwrap_or(false) {
                socks.insert(e.path());
            }
        }
    }
    socks.remove(&p.sock);
    socks
}

pub fn is_empty_dir(p: &Path) -> Result<bool> {
    Ok(std::fs::read_dir(p)?.next().is_none())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations() {
        assert_eq!(parse_duration("90s").unwrap(), 90);
        assert_eq!(parse_duration("10m").unwrap(), 600);
        assert_eq!(parse_duration("1h").unwrap(), 3600);
        assert_eq!(parse_duration("45").unwrap(), 45);
        assert!(parse_duration("5s").is_err());
        assert!(parse_duration("9h").is_err());
        assert!(parse_duration("abc").is_err());
        assert!(parse_duration("").is_err());
    }

    #[test]
    fn formatting() {
        assert_eq!(fmt_duration(42), "42s");
        assert_eq!(fmt_duration(125), "2m 05s");
        assert_eq!(fmt_duration(3720), "1h 02m");
    }
}
