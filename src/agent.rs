use crate::util::*;
use anyhow::{bail, Context, Result};
use std::os::unix::fs::FileTypeExt;
use std::process::Stdio;
use std::time::Duration;

pub fn socket_is_live(p: &Paths) -> bool {
    std::fs::symlink_metadata(&p.sock)
        .map(|m| m.file_type().is_socket())
        .unwrap_or(false)
}

pub fn start(p: &Paths, ttl_secs: u64) -> Result<u32> {
    p.ensure_base()?;
    let _ = std::fs::remove_file(&p.sock);
    let exe = std::env::current_exe().context("cannot locate own executable")?;

    let mut c = command(SSH_AGENT, p);
    c.env("SSH_ASKPASS", &exe)
        .env("SSH_ASKPASS_REQUIRE", "force")
        .env("SSH_VAULT_ASKPASS_MODE", "1");
    #[cfg(debug_assertions)]
    if let Some(v) = std::env::var_os("SSH_VAULT_TEST_ASKPASS") {
        c.env("SSH_VAULT_TEST_ASKPASS", v);
    }
    c.arg("-D")
        .arg("-U")
        .arg("-a")
        .arg(&p.sock)
        .arg("-t")
        .arg(ttl_secs.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    detach_session(&mut c);
    let child = c.spawn().context("failed to start ssh-agent")?;
    let pid = child.id();

    for _ in 0..50 {
        if socket_is_live(p) {
            return Ok(pid);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    terminate(pid, "ssh-agent");
    bail!("the ssh-agent did not create its socket")
}

/// Loads all keys in one ssh-add call so a shared passphrase is asked for once.
/// Returns true if every key loaded; ssh-add keeps going after a failed key.
pub fn add_keys(p: &Paths, keys: &[std::path::PathBuf], ttl_secs: u64, keychain: bool) -> Result<bool> {
    let mut c = command(SSH_ADD, p);
    c.env("SSH_AUTH_SOCK", &p.sock);
    if keychain {
        c.arg("--apple-use-keychain");
    }
    let status = c
        .arg("-c")
        .arg("-t")
        .arg(ttl_secs.to_string())
        .args(keys)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status()
        .context("failed to run ssh-add")?;
    Ok(status.success())
}

pub fn loaded_comments(p: &Paths) -> Vec<String> {
    let Ok(o) = command(SSH_ADD, p).env("SSH_AUTH_SOCK", &p.sock).arg("-l").output() else {
        return vec![];
    };
    if !o.status.success() {
        return vec![];
    }
    String::from_utf8_lossy(&o.stdout)
        .lines()
        .map(|l| l.split_whitespace().nth(2).unwrap_or("?").to_string())
        .collect()
}
