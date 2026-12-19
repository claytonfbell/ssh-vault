use crate::util::*;
use crate::{output, permissions, state, vault};
use anyhow::Result;
use std::path::{Path, PathBuf};
use std::process::Stdio;

#[derive(Default)]
struct Report {
    warn: usize,
    fail: usize,
}

impl Report {
    fn ok(&self, m: impl AsRef<str>) {
        output::status(output::Level::Success, m.as_ref());
    }
    fn info(&self, m: impl AsRef<str>) {
        output::status(output::Level::Info, m.as_ref());
    }
    fn warn(&mut self, m: impl AsRef<str>) {
        self.warn += 1;
        output::status(output::Level::Warning, m.as_ref());
    }
    fn fail(&mut self, m: impl AsRef<str>) {
        self.fail += 1;
        output::status(output::Level::Failure, m.as_ref());
    }
}

fn has_no_passphrase(p: &Paths, key: &Path) -> bool {
    command(SSH_KEYGEN, p)
        .args(["-y", "-P", ""])
        .arg("-f")
        .arg(key)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn check_permissions(p: &Paths, r: &mut Report) {
    let v = permissions::scan(p);
    if v.is_empty() {
        r.ok("Permissions on ~/.ssh-vault, ~/.ssh and private keys are compliant");
        return;
    }
    for x in &v {
        r.fail(x.describe());
    }
    r.info(format!(
        "Permissions must be fixed before ssh-vault will run; fix with `{}` or run any ssh-vault command from a terminal to be offered a fix",
        permissions::fix_command(&v)
    ));
}

fn check_agents(p: &Paths, r: &mut Report) {
    if let Some(v) = std::env::var_os("SSH_AUTH_SOCK") {
        if PathBuf::from(&v) != p.sock {
            r.info(format!(
                "SSH_AUTH_SOCK points at {} (fine for normal mount-only use; only `open --agent` uses the vault socket)",
                PathBuf::from(v).display()
            ));
        } else {
            r.ok("SSH_AUTH_SOCK points at the vault socket");
        }
    }
    for s in agent_sockets(p) {
        let out = command(SSH_ADD, p).env("SSH_AUTH_SOCK", &s).arg("-l").output();
        match out {
            Ok(o) if o.status.success() => {
                let lines: Vec<String> = String::from_utf8_lossy(&o.stdout)
                    .lines()
                    .map(|l| {
                        let mut f = l.split_whitespace();
                        let comment = f.nth(2).unwrap_or("?");
                        let kind = l.rsplit(' ').next().unwrap_or("");
                        format!("{comment} {kind}")
                    })
                    .collect();
                r.warn(format!(
                    "Agent {} holds {} identit{}: {}  (clear with `SSH_AUTH_SOCK={} ssh-add -D`)",
                    s.display(),
                    lines.len(),
                    if lines.len() == 1 { "y" } else { "ies" },
                    lines.join(", "),
                    s.display()
                ));
            }
            Ok(o) if o.status.code() == Some(1) => r.ok(format!("Agent {} holds no identities", s.display())),
            _ => r.info(format!("Agent socket {} is not reachable", s.display())),
        }
    }
}

fn check_config(p: &Paths, r: &mut Report) {
    let Ok(text) = std::fs::read_to_string(p.ssh_dir.join("config")) else { return };
    let mut hit = false;
    for (i, line) in text.lines().enumerate() {
        let l = line.split('#').next().unwrap_or("").trim();
        let mut it = l.split_whitespace();
        let (Some(k), v) = (it.next(), it.next().unwrap_or("")) else { continue };
        let (k, v) = (k.to_lowercase(), v.to_lowercase());
        let msg = match k.as_str() {
            "usekeychain" if v == "yes" => Some("UseKeychain yes lets plain ssh read Keychain passphrases (keeps keys prompt-free while the vault is open; remember anything running as you can then use the keys during that window)"),
            "addkeystoagent" if v != "no" => Some("AddKeysToAgent leaves keys in your regular agent; `ssh-vault close` evicts them, but they stay usable until you close"),
            "forwardagent" if v == "yes" => Some("ForwardAgent yes exposes your agent to remote hosts"),
            "identityagent" => Some("IdentityAgent overrides SSH_AUTH_SOCK and may bypass the vault agent"),
            _ => None,
        };
        if let Some(m) = msg {
            hit = true;
            r.warn(format!("{}:{}: {m}", p.ssh_dir.join("config").display(), i + 1));
        }
    }
    if !hit {
        r.ok("SSH config has no auto-loading or agent-override directives");
    }
}

fn check_keys(p: &Paths, r: &mut Report) {
    let Ok(rd) = std::fs::read_dir(&p.ssh_dir) else { return };
    let (mut total, mut open_keys) = (0, Vec::new());
    for e in rd.flatten() {
        let path = e.path();
        let Ok(md) = std::fs::symlink_metadata(&path) else { continue };
        if md.file_type().is_symlink() {
            if let Ok(t) = std::fs::read_link(&path) {
                r.warn(format!("{} is a symlink to {}", path.display(), t.display()));
            }
            continue;
        }
        if md.is_file() && looks_like_private_key(&path) {
            total += 1;
            if has_no_passphrase(p, &path) {
                open_keys.push(e.file_name().to_string_lossy().into_owned());
            }
        }
    }
    if total == 0 {
        return;
    }
    if open_keys.is_empty() {
        r.ok(format!("{total} private key(s), all passphrase-protected"));
    } else {
        r.warn(format!(
            "{} of {total} private key(s) have NO passphrase (readable by anything while mounted): {}",
            open_keys.len(),
            open_keys.join(", ")
        ));
    }
}

fn check_plaintext_copies(p: &Paths, r: &mut Report) {
    let Ok(rd) = std::fs::read_dir(&p.home) else { return };
    let mut found = Vec::new();
    for e in rd.flatten() {
        let path = e.path();
        let name = e.file_name().to_string_lossy().to_lowercase();
        let Ok(md) = std::fs::symlink_metadata(&path) else { continue };
        if !md.is_file() || name.starts_with(".ssh.pre-vault-") {
            continue;
        }
        let by_name = name.ends_with(".pem") || name.ends_with(".ppk") || name.ends_with(".p12")
            || name.starts_with("id_") || (name.ends_with(".tar") && name.contains("ssh"));
        if (md.len() < 1 << 20 && looks_like_private_key(&path)) || by_name {
            found.push(path);
        }
    }
    found.sort();
    if found.is_empty() {
        r.ok("No plaintext key copies at the top level of your home folder");
    }
    for f in found {
        r.warn(format!("Possible plaintext key material outside the vault: {}", f.display()));
    }
}

pub fn run(p: &Paths) -> Result<()> {
    let mut r = Report::default();
    output::section("SSH Vault doctor");

    match command(FDESETUP, p).arg("status").output() {
        Ok(o) if String::from_utf8_lossy(&o.stdout).contains("FileVault is On") => r.ok("FileVault is on"),
        _ => r.warn("FileVault is not confirmed on; deleted plaintext keys may remain recoverable"),
    }

    if p.image.exists() {
        r.ok(format!("Vault image present: {}", p.image.display()));
    } else {
        r.warn("No vault image: run `ssh-vault init` for a fresh vault or `ssh-vault migrate --dry-run` to protect existing ~/.ssh");
    }
    let mount = vault::find_mount(p)?;
    match (std::fs::symlink_metadata(&p.ssh_dir), &mount) {
        (Err(_), _) => r.info(format!("{} does not exist", p.ssh_dir.display())),
        (Ok(_), Some(_)) => r.info("Vault is mounted (open session)"),
        (Ok(m), None) if m.is_dir() && is_empty_dir(&p.ssh_dir)? => {
            r.ok(format!("{} is empty (closed)", p.ssh_dir.display()))
        }
        (Ok(_), None) if p.image.exists() => {
            r.fail(format!("{} has files outside the vault", p.ssh_dir.display()))
        }
        (Ok(_), None) => r.warn(format!("{} is a normal folder; keys are not vaulted", p.ssh_dir.display())),
    }
    if let Ok(Some(s)) = state::read(p) {
        r.info(match s.agent_pid {
            Some(a) => format!("Session state present, agent pid {a}"),
            None => "Session state present (mount only)".to_string(),
        });
    }

    check_permissions(p, &mut r);
    check_agents(p, &mut r);
    check_config(p, &mut r);
    check_keys(p, &mut r);
    check_plaintext_copies(p, &mut r);

    let summary = format!("{} warning(s), {} failure(s)", r.warn, r.fail);
    if r.fail > 0 {
        output::status(output::Level::Failure, summary);
        std::process::exit(1);
    } else if r.warn > 0 {
        output::status(output::Level::Warning, summary);
    } else {
        output::status(output::Level::Success, format!("Audit clear: {summary}"));
    }
    Ok(())
}
