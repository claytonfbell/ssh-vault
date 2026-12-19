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
    bail!("ssh-agent did not create its socket")
}

pub fn add_key(p: &Paths, key: &std::path::Path, ttl_secs: u64) -> Result<()> {
    let status = command(SSH_ADD, p)
        .env("SSH_AUTH_SOCK", &p.sock)
        .arg("-c")
        .arg("-t")
        .arg(ttl_secs.to_string())
        .arg(key)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status()
        .context("failed to run ssh-add")?;
    if !status.success() {
        bail!("ssh-add failed for {}", key.display());
    }
    Ok(())
}
