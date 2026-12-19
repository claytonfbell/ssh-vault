use crate::util::*;
use crate::{agent, output, state, vault};
use anyhow::{bail, Context, Result};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

extern "C" fn ignore_sigint(_: libc::c_int) {}

const LSOF: &str = "/usr/sbin/lsof";

pub struct OpenOpts {
    pub keys: Vec<String>,
    pub all: bool,
    pub agent: bool,
    pub no_keychain: bool,
}

pub struct CloseOpts {
    /// skip the retries and detach with -force immediately
    pub force_now: bool,
    /// never force: fail if the vault is busy
    pub graceful: bool,
}

fn validate_key_name(name: &str) -> Result<()> {
    if name.is_empty() || name.starts_with('.') || name.contains('/') || name.ends_with(".pub") {
        bail!("invalid key name {name:?}: use a private key file name inside the vault");
    }
    Ok(())
}

fn session_is_live(p: &Paths, s: &state::State) -> bool {
    s.expires_at > now()
        && s.agent_pid.map_or(true, |a| proc_is(a, "ssh-agent"))
        && vault::find_mount(p).ok().flatten().is_some()
}

pub fn open(p: &Paths, ttl: &str, o: OpenOpts) -> Result<()> {
    require_tty("open")?;
    let ttl_secs = parse_duration(ttl)?;
    let cfg = state::read_config(p)?;
    let agent_mode = o.agent || o.all || !o.keys.is_empty() || cfg.agent;
    let keychain = cfg.keychain && !o.no_keychain;

    // explicit --key wins, then --all, then configured default_keys; otherwise every key in the vault
    let wanted: Option<Vec<String>> = if !o.keys.is_empty() {
        Some(o.keys.clone())
    } else if o.all || cfg.default_keys.is_empty() {
        None
    } else {
        Some(cfg.default_keys.clone())
    };
    if let Some(names) = &wanted {
        for k in names {
            validate_key_name(k)?;
        }
    }

    if let Some(s) = state::read(p).unwrap_or(None) {
        if session_is_live(p, &s) {
            bail!(
                "already open, closes in {}. Run `ssh-vault close` first.",
                fmt_duration(s.expires_at - now())
            );
        }
        output::status(output::Level::Info, "Cleaning up a stale session...");
        close(p, &CloseOpts { force_now: false, graceful: false })?;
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
    let result = (|| -> Result<(u64, Option<(Vec<String>, bool)>)> {
        let keys = if agent_mode {
            match &wanted {
                Some(names) => {
                    for k in names {
                        let kp = p.ssh_dir.join(k);
                        if !std::fs::metadata(&kp).map(|m| m.is_file()).unwrap_or(false) {
                            bail!("key {k:?} not found in the vault");
                        }
                    }
                    names.clone()
                }
                None => {
                    let found = discover_keys(&p.ssh_dir);
                    if found.is_empty() {
                        bail!("no private keys found in the vault");
                    }
                    found
                }
            }
        } else {
            vec![]
        };

        let opened_at = now();
        let expires_at = opened_at + ttl_secs;
        let mut st = state::State {
            agent_pid: None,
            watchdog_pid: None,
            opened_at,
            expires_at,
            keys: keys.clone(),
        };
        if agent_mode {
            st.agent_pid = Some(agent::start(p, ttl_secs)?);
        }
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

        if !agent_mode {
            return Ok((expires_at, None));
        }
        output::status(
            output::Level::Info,
            format!("Loading {} key(s): {}", keys.len(), keys.join(", ")),
        );
        let paths: Vec<_> = keys.iter().map(|k| p.ssh_dir.join(k)).collect();
        let all_ok = agent::add_keys(p, &paths, ttl_secs, keychain)?;
        let loaded = agent::loaded_comments(p);
        if loaded.is_empty() {
            bail!("no keys could be loaded");
        }
        Ok((expires_at, Some((loaded, all_ok))))
    })();

    match result {
        Ok((_, loaded)) => {
            output::status(
                output::Level::Success,
                format!("Vault mounted at {}", p.ssh_dir.display()),
            );
            if let Some((loaded, all_ok)) = loaded {
                if !all_ok {
                    output::status(
                        output::Level::Warning,
                        "Some keys failed to load (wrong passphrase or unsupported format)",
                    );
                }
                output::status(
                    output::Level::Success,
                    format!(
                        "Loaded {} identit{} into {}: {}",
                        loaded.len(),
                        if loaded.len() == 1 { "y" } else { "ies" },
                        p.sock.display(),
                        loaded.join(", ")
                    ),
                );
                output::status(output::Level::Info, "Each key use asks for confirmation");
            }
            output::status(
                output::Level::Info,
                format!(
                    "🕒 Locks automatically in {}; run `ssh-vault close` to lock now",
                    fmt_duration(ttl_secs)
                ),
            );
            Ok(())
        }
        Err(e) => {
            let _ = close(p, &CloseOpts { force_now: true, graceful: false });
            Err(e)
        }
    }
}

/// Remove the vault's public keys from every regular agent so nothing stays usable after closing.
fn evict_keys(p: &Paths) -> usize {
    let pubs: Vec<PathBuf> = std::fs::read_dir(&p.ssh_dir)
        .map(|rd| {
            rd.flatten()
                .map(|e| e.path())
                .filter(|f| f.extension().is_some_and(|x| x == "pub") && f.is_file())
                .collect()
        })
        .unwrap_or_default();
    if pubs.is_empty() {
        return 0;
    }
    let mut removed = 0;
    for sock in agent_sockets(p) {
        if let Ok(o) = command(SSH_ADD, p)
            .env("SSH_AUTH_SOCK", &sock)
            .arg("-d")
            .args(&pubs)
            .stdin(Stdio::null())
            .output()
        {
            removed += String::from_utf8_lossy(&o.stdout)
                .lines()
                .chain(String::from_utf8_lossy(&o.stderr).lines())
                .filter(|l| l.starts_with("Identity removed"))
                .count();
        }
    }
    removed
}

/// Processes with files or a working directory inside the vault, as "name (pid N)".
fn blockers(p: &Paths, mountpoint: &Path) -> Vec<String> {
    let Ok(o) = command(LSOF, p).args(["-F", "pc", "+D"]).arg(mountpoint).output() else {
        return vec![];
    };
    let (mut out, mut pid) = (Vec::<String>::new(), String::new());
    for l in String::from_utf8_lossy(&o.stdout).lines() {
        if let Some(v) = l.strip_prefix('p') {
            pid = v.to_string();
        } else if let Some(c) = l.strip_prefix('c') {
            let s = format!("{c} (pid {pid})");
            if !out.contains(&s) {
                out.push(s);
            }
        }
    }
    out
}

pub fn close(p: &Paths, o: &CloseOpts) -> Result<()> {
    let st = state::read(p).unwrap_or(None);
    let me = std::process::id();
    let mount = vault::find_mount(p)?;

    if mount.is_some() {
        let n = evict_keys(p);
        if n > 0 {
            output::status(
                output::Level::Info,
                format!("Removed {n} vault key(s) from your regular ssh-agents"),
            );
        }
    }
    if let Some(a) = st.as_ref().and_then(|s| s.agent_pid) {
        if terminate(a, "ssh-agent") {
            output::status(output::Level::Info, "Stopped ssh-agent");
        }
    }
    if std::fs::remove_file(&p.sock).is_ok() {
        output::status(output::Level::Info, "Removed agent socket");
    }

    if let Some(m) = &mount {
        let target = m.detach_target();
        let mut forced = false;
        let first = if o.force_now {
            forced = true;
            match &target {
                Some(t) => vault::detach(p, t, true),
                None => Ok(()),
            }
        } else {
            vault::detach_with_retry(p, m, false)
        };
        if let Err(e) = first {
            let who = m.mountpoint.as_deref().map(|mp| blockers(p, mp)).unwrap_or_default();
            if !who.is_empty() {
                output::status(
                    output::Level::Warning,
                    format!("in use by: {}", who.join(", ")),
                );
            }
            if o.graceful {
                bail!("{e}\nthe auto-lock timer is still running; retry without --graceful to force");
            }
            forced = true;
            if let Some(t) = &target {
                vault::detach(p, t, true)?;
            }
        }
        if forced {
            output::status(output::Level::Warning, "🔒 Vault locked (forced)");
        } else {
            output::status(output::Level::Locked, "Vault locked");
        }
    }

    if vault::find_mount(p)?.is_some() {
        bail!("vault is still mounted; the auto-lock timer is still running");
    }
    if let Some(w) = st.as_ref().and_then(|s| s.watchdog_pid) {
        if w != me {
            terminate(w, "ssh-vault");
        }
    }
    state::clear(p);

    if let Ok(rd) = std::fs::read_dir(&p.ssh_dir) {
        let left: Vec<String> = rd.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
        if !left.is_empty() {
            output::status(
                output::Level::Warning,
                format!(
                    "{} has files while closed (created by a program, not the vault): {}",
                    p.ssh_dir.display(),
                    left.join(", ")
                ),
            );
        }
    }
    output::status(
        output::Level::Locked,
        "Closed: vault not mounted, no agent",
    );
    Ok(())
}

pub fn status(p: &Paths) -> Result<()> {
    let st = state::read(p)?;
    let mount = vault::find_mount(p)?;
    output::section("Vault status");
    match &st {
        Some(s) => {
            let left = s.expires_at.saturating_sub(now());
            let live = session_is_live(p, s);
            output::field_status(
                if live {
                    output::Level::Success
                } else {
                    output::Level::Warning
                },
                "state",
                if live {
                    "OPEN"
                } else {
                    "STALE (run `ssh-vault close`)"
                },
            );
            output::field("locks in", fmt_duration(left));
            output::field(
                "mode",
                if s.agent_pid.is_some() {
                    "mount + dedicated agent"
                } else {
                    "mount only"
                },
            );
            if !s.keys.is_empty() {
                output::field("keys", s.keys.join(", "));
            }
        }
        None if mount.is_some() => output::field_status(
            output::Level::Warning,
            "state",
            "MOUNTED without a session (run `ssh-vault close`)",
        ),
        None => output::field_status(output::Level::Locked, "state", "CLOSED"),
    }
    output::field(
        "vault",
        match &mount {
            Some(m) => format!(
                "mounted at {}",
                m.mountpoint.as_deref().unwrap_or(Path::new("?")).display()
            ),
            None => "not mounted".into(),
        },
    );
    if st.as_ref().is_some_and(|s| s.agent_pid.is_some()) {
        let live = agent::socket_is_live(p);
        output::field(
            "socket",
            format!(
                "{} ({} {})",
                p.sock.display(),
                if live { "✅" } else { "⚠️" },
                if live { "listening" } else { "absent" }
            ),
        );
    }
    Ok(())
}

pub fn watchdog(p: &Paths) -> Result<()> {
    let me = std::process::id();
    let mut tick = 0u32;
    loop {
        std::thread::sleep(Duration::from_secs(1));
        tick += 1;
        match state::read(p) {
            Ok(None) => return Ok(()),
            Ok(Some(s)) => {
                if s.watchdog_pid.is_some_and(|w| w != me) {
                    return Ok(());
                }
                let agent_dead = s.agent_pid.is_some_and(|a| !proc_is(a, "ssh-agent"));
                if now() >= s.expires_at || agent_dead {
                    if close(p, &CloseOpts { force_now: false, graceful: false }).is_ok() {
                        return Ok(());
                    }
                    std::thread::sleep(Duration::from_secs(10));
                } else if tick % 5 == 0 && vault::find_mount(p).ok().flatten().is_none() {
                    state::clear(p);
                    return Ok(());
                }
            }
            Err(_) => {
                if close(p, &CloseOpts { force_now: false, graceful: false }).is_ok() {
                    return Ok(());
                }
                std::thread::sleep(Duration::from_secs(10));
            }
        }
    }
}

pub fn lock_empty_dir(dir: &Path) -> Result<()> {
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o500))?;
    Ok(())
}
