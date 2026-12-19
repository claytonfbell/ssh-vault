use crate::util::*;
use crate::{agent, state, vault};
use anyhow::{bail, Context, Result};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

extern "C" fn ignore_sigint(_: libc::c_int) {}

fn validate_key_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.starts_with('.')
        || name.contains('/')
        || name.ends_with(".pub")
    {
        bail!("invalid key name {name:?}: use a private key file name inside the vault");
    }
    Ok(())
}

pub fn open(p: &Paths, ttl: &str, keys: Vec<String>) -> Result<()> {
    require_tty("open")?;
    let ttl_secs = parse_duration(ttl)?;

    let keys = if keys.is_empty() {
        state::read_config(p)?.default_keys
    } else {
        keys
    };
    if keys.is_empty() {
        bail!("no keys selected: pass --key NAME or set default_keys in {}", p.config.display());
    }
    for k in &keys {
        validate_key_name(k)?;
    }

    if let Some(s) = state::read(p).unwrap_or(None) {
        if proc_is(s.agent_pid, "ssh-agent") && s.expires_at > now() {
            bail!(
                "already open, expires in {}. Run `ssh-vault close` first.",
                fmt_duration(s.expires_at - now())
            );
        }
        println!("cleaning up a stale session...");
        close(p, true)?;
    }
    if vault::find_mount(p)?.is_some() {
        bail!("the vault is already mounted; run `ssh-vault close` first");
    }
    if !p.image.exists() {
        bail!("no vault found at {}; run `ssh-vault init` or `migrate`", p.image.display());
    }
    let md = std::fs::symlink_metadata(&p.ssh_dir)
        .with_context(|| format!("{} is missing", p.ssh_dir.display()))?;
    if !md.is_dir() || !is_empty_dir(&p.ssh_dir)? {
        bail!(
            "{} must be an empty directory so the vault can be mounted on it (not yet migrated?)",
            p.ssh_dir.display()
        );
    }

    unsafe { libc::signal(libc::SIGINT, ignore_sigint as *const () as usize) };

    vault::attach(p, &p.ssh_dir)?;
    let result = (|| -> Result<u64> {
        for k in &keys {
            let path = p.ssh_dir.join(k);
            if !std::fs::metadata(&path).map(|m| m.is_file()).unwrap_or(false) {
                bail!("key {k:?} not found in the vault");
            }
        }
        let agent_pid = agent::start(p, ttl_secs)?;
        let opened_at = now();
        let expires_at = opened_at + ttl_secs;
        let mut st = state::State {
            agent_pid,
            watchdog_pid: None,
            opened_at,
            expires_at,
            keys: keys.clone(),
        };
        state::write(p, &st)?;

        let exe = std::env::current_exe()?;
        let mut w = command(exe.to_str().context("non-utf8 exe path")?, p);
        w.arg("watchdog")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        detach_session(&mut w);
        st.watchdog_pid = Some(w.spawn().context("failed to start watchdog")?.id());
        state::write(p, &st)?;

        for k in &keys {
            agent::add_key(p, &p.ssh_dir.join(k), ttl_secs)?;
        }
        Ok(expires_at)
    })();

    match result {
        Ok(expires_at) => {
            println!("open for {} (until unix time {expires_at})", fmt_duration(ttl_secs));
            println!("agent socket: {}", p.sock.display());
            println!("each key use asks for confirmation; run `ssh-vault close` when finished");
            Ok(())
        }
        Err(e) => {
            let _ = close(p, true);
            Err(e)
        }
    }
}

pub fn close(p: &Paths, force: bool) -> Result<()> {
    let st = state::read(p).unwrap_or(None);
    let me = std::process::id();

    if let Some(s) = &st {
        if let Some(w) = s.watchdog_pid {
            if w != me {
                terminate(w, "ssh-vault");
            }
        }
        if terminate(s.agent_pid, "ssh-agent") {
            println!("stopped ssh-agent");
        }
    }
    if std::fs::remove_file(&p.sock).is_ok() {
        println!("removed agent socket");
    }

    let mut failure = None;
    if let Some(m) = vault::find_mount(p)? {
        match vault::detach_with_retry(p, &m, force) {
            Ok(()) => println!("vault locked"),
            Err(e) => failure = Some(e),
        }
    }
    if failure.is_none() {
        state::clear(p);
    }
    if vault::find_mount(p)?.is_some() {
        let e = failure.unwrap_or_else(|| anyhow::anyhow!("vault is still mounted"));
        bail!("{e}\nfiles are still in use; retry with `ssh-vault close --force`");
    }
    println!("closed: no agent, vault not mounted");
    Ok(())
}

pub fn status(p: &Paths) -> Result<()> {
    let st = state::read(p)?;
    let mount = vault::find_mount(p)?;
    let sock = agent::socket_is_live(p);
    match &st {
        Some(s) => {
            let alive = proc_is(s.agent_pid, "ssh-agent");
            let left = s.expires_at.saturating_sub(now());
            println!("state:    {}", if alive && left > 0 { "OPEN" } else { "STALE (run `ssh-vault close`)" });
            println!("expires:  in {}", fmt_duration(left));
            println!("keys:     {}", s.keys.join(", "));
        }
        None => println!("state:    CLOSED"),
    }
    println!(
        "vault:    {}",
        match &mount {
            Some(m) => format!("mounted at {}", m.mountpoint.as_deref().unwrap_or(Path::new("?")).display()),
            None => "not mounted".into(),
        }
    );
    println!("socket:   {} ({})", p.sock.display(), if sock { "listening" } else { "absent" });
    Ok(())
}

pub fn watchdog(p: &Paths) -> Result<()> {
    let me = std::process::id();
    loop {
        std::thread::sleep(Duration::from_secs(1));
        match state::read(p) {
            Ok(None) => return Ok(()),
            Ok(Some(s)) => {
                if s.watchdog_pid.is_some_and(|w| w != me) {
                    return Ok(());
                }
                if now() >= s.expires_at || !proc_is(s.agent_pid, "ssh-agent") {
                    let _ = close(p, true);
                    return Ok(());
                }
            }
            Err(_) => {
                let _ = close(p, true);
                return Ok(());
            }
        }
    }
}

pub fn lock_empty_dir(dir: &Path) -> Result<()> {
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o500))?;
    Ok(())
}
