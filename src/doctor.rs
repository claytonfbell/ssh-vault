use crate::util::*;
use crate::{state, vault};
use anyhow::Result;
use std::collections::BTreeSet;
use std::io::Read;
use std::os::unix::fs::FileTypeExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;

#[derive(Default)]
struct Report {
    warn: usize,
    fail: usize,
}

impl Report {
    fn ok(&self, m: impl AsRef<str>) {
        println!("[ ok ] {}", m.as_ref());
    }
    fn info(&self, m: impl AsRef<str>) {
        println!("[info] {}", m.as_ref());
    }
    fn warn(&mut self, m: impl AsRef<str>) {
        self.warn += 1;
        println!("[warn] {}", m.as_ref());
    }
    fn fail(&mut self, m: impl AsRef<str>) {
        self.fail += 1;
        println!("[FAIL] {}", m.as_ref());
    }
}

fn head(path: &Path, n: usize) -> Vec<u8> {
    let mut buf = vec![0u8; n];
    let Ok(mut f) = std::fs::File::open(path) else { return vec![] };
    let got = f.read(&mut buf).unwrap_or(0);
    buf.truncate(got);
    buf
}

fn looks_like_private_key(path: &Path) -> bool {
    let h = head(path, 64);
    let s = String::from_utf8_lossy(&h);
    s.starts_with("-----BEGIN") && s.contains("PRIVATE KEY") || s.starts_with("openssh-key-v1")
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

fn agent_sockets(p: &Paths) -> BTreeSet<PathBuf> {
    let mut socks = BTreeSet::new();
    if let Some(v) = std::env::var_os("SSH_AUTH_SOCK") {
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

fn check_agents(p: &Paths, r: &mut Report) {
    if let Some(v) = std::env::var_os("SSH_AUTH_SOCK") {
        if PathBuf::from(&v) != p.sock {
            r.warn(format!(
                "SSH_AUTH_SOCK points at {} (not the vault socket); add `eval \"$(ssh-vault env)\"` to your shell profile",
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
                    "agent {} holds {} identit{}: {}  (clear with `SSH_AUTH_SOCK={} ssh-add -D`)",
                    s.display(),
                    lines.len(),
                    if lines.len() == 1 { "y" } else { "ies" },
                    lines.join(", "),
                    s.display()
                ));
            }
            Ok(o) if o.status.code() == Some(1) => r.ok(format!("agent {} holds no identities", s.display())),
            _ => r.info(format!("agent socket {} is not reachable", s.display())),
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
            "usekeychain" if v == "yes" => Some("UseKeychain yes stores key passphrases in your Keychain, so keys load without a prompt"),
            "addkeystoagent" if v != "no" => Some("AddKeysToAgent loads keys into whatever agent is running, bypassing the vault"),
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
        r.ok("ssh config has no auto-loading or agent-override directives");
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
        r.ok("no plaintext key copies at the top level of your home folder");
    }
    for f in found {
        r.warn(format!("possible plaintext key material outside the vault: {}", f.display()));
    }
}

pub fn run(p: &Paths) -> Result<()> {
    let mut r = Report::default();

    match command(FDESETUP, p).arg("status").output() {
        Ok(o) if String::from_utf8_lossy(&o.stdout).contains("FileVault is On") => r.ok("FileVault is on"),
        _ => r.warn("FileVault is not confirmed on; deleted plaintext keys may remain recoverable"),
    }

    if p.image.exists() {
        r.ok(format!("vault image present: {}", p.image.display()));
    } else {
        r.warn("no vault yet: run `ssh-vault migrate --dry-run`, then `migrate`");
    }
    let mount = vault::find_mount(p)?;
    match (std::fs::symlink_metadata(&p.ssh_dir), &mount) {
        (Err(_), _) => r.info(format!("{} does not exist", p.ssh_dir.display())),
        (Ok(_), Some(_)) => r.info("vault is mounted (open session)"),
        (Ok(m), None) if m.is_dir() && is_empty_dir(&p.ssh_dir)? => {
            r.ok(format!("{} is empty (closed)", p.ssh_dir.display()))
        }
        (Ok(_), None) if p.image.exists() => {
            r.fail(format!("{} has files outside the vault", p.ssh_dir.display()))
        }
        (Ok(_), None) => r.warn(format!("{} is a normal folder; keys are not vaulted", p.ssh_dir.display())),
    }
    if let Ok(Some(s)) = state::read(p) {
        r.info(format!("session state present, agent pid {}", s.agent_pid));
    }

    check_agents(p, &mut r);
    check_config(p, &mut r);
    check_keys(p, &mut r);
    check_plaintext_copies(p, &mut r);

    println!("\n{} warning(s), {} failure(s)", r.warn, r.fail);
    if r.fail > 0 {
        std::process::exit(1);
    }
    Ok(())
}
