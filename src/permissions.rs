use crate::output::{self, Level};
use crate::util::*;
use anyhow::{bail, Result};
use std::io::{BufRead, IsTerminal, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

const GROUP_OTHER: u32 = 0o077;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Violation {
    pub path: PathBuf,
    pub mode: u32,
}

impl Violation {
    pub fn describe(&self) -> String {
        format!(
            "{} has mode {:04o} (accessible by group/others)",
            self.path.display(),
            self.mode
        )
    }
}

fn is_loose(mode: u32) -> bool {
    mode & GROUP_OTHER != 0
}

fn check(path: &Path, out: &mut Vec<Violation>) {
    let Ok(md) = std::fs::symlink_metadata(path) else { return };
    if md.file_type().is_symlink() {
        return;
    }
    let mode = md.mode() & 0o7777;
    if is_loose(mode) {
        out.push(Violation { path: path.to_path_buf(), mode });
    }
}

pub fn scan(p: &Paths) -> Vec<Violation> {
    let mut out = Vec::new();
    for path in [&p.base, &p.state, &p.config, &p.sock, &p.ssh_dir] {
        check(path, &mut out);
    }
    if let Ok(rd) = std::fs::read_dir(&p.ssh_dir) {
        let mut keys: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|path| {
                std::fs::symlink_metadata(path).is_ok_and(|m| m.is_file()) && looks_like_private_key(path)
            })
            .collect();
        keys.sort();
        for k in keys {
            check(&k, &mut out);
        }
    }
    out
}

fn shell_quote(p: &Path) -> String {
    format!("'{}'", p.to_string_lossy().replace('\'', r"'\''"))
}

pub fn fix_command(v: &[Violation]) -> String {
    let paths: Vec<String> = v.iter().map(|x| shell_quote(&x.path)).collect();
    format!("chmod go-rwx {}", paths.join(" "))
}

fn apply_fix(v: &[Violation]) -> Vec<String> {
    v.iter()
        .filter_map(|x| {
            std::fs::set_permissions(&x.path, std::fs::Permissions::from_mode(x.mode & !GROUP_OTHER))
                .err()
                .map(|e| format!("{}: {e}", x.path.display()))
        })
        .collect()
}

fn is_yes(answer: &str) -> bool {
    matches!(answer.trim().to_lowercase().as_str(), "y" | "yes")
}

fn confirm_fix() -> Result<bool> {
    print!("Fix these permissions now? [y/N]: ");
    std::io::stdout().flush()?;
    let mut answer = String::new();
    std::io::stdin().lock().read_line(&mut answer)?;
    Ok(is_yes(&answer))
}

pub fn enforce(p: &Paths) -> Result<()> {
    let v = scan(p);
    if v.is_empty() {
        return Ok(());
    }
    output::status(Level::Failure, "Critical: ssh-vault will not run until these permissions are fixed");
    for x in &v {
        output::status(Level::Failure, x.describe());
    }
    let cmd = fix_command(&v);
    output::status(Level::Info, format!("Fix it yourself with: {cmd}"));

    if !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
        bail!("insecure permissions; run the command above, or re-run from a terminal to be offered a fix");
    }
    if !confirm_fix()? {
        bail!("insecure permissions left unchanged; run the command above to fix them");
    }

    let failures = apply_fix(&v);
    for f in &failures {
        output::status(Level::Failure, format!("Could not fix {f}"));
    }
    let remaining = scan(p);
    if remaining.is_empty() {
        output::status(Level::Success, "Permissions fixed");
        return Ok(());
    }
    output::status(
        Level::Info,
        format!("Fix it yourself with: {} (add sudo if the files are owned by another user)", fix_command(&remaining)),
    );
    bail!("permissions are still not compliant");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(label: &str) -> PathBuf {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let d = std::env::temp_dir().join(format!("ssh-vault-perm-{label}-{}-{nonce}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn paths_in(home: &Path) -> Paths {
        let base = home.join(".ssh-vault");
        Paths {
            ssh_dir: home.join(".ssh"),
            image: base.join("vault.sparsebundle"),
            sock: base.join("agent.sock"),
            state: base.join("state.json"),
            config: base.join("config.json"),
            base,
            home: home.to_path_buf(),
        }
    }

    fn chmod(path: &Path, mode: u32) {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn loose_means_any_group_or_other_bit() {
        assert!(!is_loose(0o600));
        assert!(!is_loose(0o700));
        assert!(!is_loose(0o500));
        assert!(is_loose(0o640));
        assert!(is_loose(0o604));
        assert!(is_loose(0o755));
    }

    #[test]
    fn yes_answers() {
        assert!(is_yes("y\n"));
        assert!(is_yes(" YES "));
        assert!(!is_yes("n"));
        assert!(!is_yes(""));
    }

    #[test]
    fn quoting_survives_single_quotes() {
        assert_eq!(shell_quote(Path::new("/a b/it's")), r"'/a b/it'\''s'");
    }

    #[test]
    fn scan_flags_loose_dirs_and_keys_only() {
        let home = temp_dir("scan");
        let p = paths_in(&home);
        std::fs::create_dir_all(&p.ssh_dir).unwrap();
        std::fs::create_dir_all(&p.base).unwrap();
        chmod(&p.ssh_dir, 0o755);
        chmod(&p.base, 0o700);
        let key = p.ssh_dir.join("id_test");
        std::fs::write(&key, "-----BEGIN OPENSSH PRIVATE KEY-----\n").unwrap();
        chmod(&key, 0o644);
        let cfg = p.ssh_dir.join("config");
        std::fs::write(&cfg, "Host *\n").unwrap();
        chmod(&cfg, 0o644);

        let found: Vec<PathBuf> = scan(&p).into_iter().map(|v| v.path).collect();
        assert_eq!(found, vec![p.ssh_dir.clone(), key.clone()]);

        let v = scan(&p);
        assert!(apply_fix(&v).is_empty());
        assert!(scan(&p).is_empty());
        assert_eq!(std::fs::metadata(&key).unwrap().mode() & 0o7777, 0o600);
        assert_eq!(std::fs::metadata(&p.ssh_dir).unwrap().mode() & 0o7777, 0o700);
        assert_eq!(std::fs::metadata(&cfg).unwrap().mode() & 0o7777, 0o644);

        std::fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn locked_read_only_ssh_dir_is_compliant() {
        let home = temp_dir("locked");
        let p = paths_in(&home);
        std::fs::create_dir_all(&p.ssh_dir).unwrap();
        chmod(&p.ssh_dir, 0o500);
        assert!(scan(&p).is_empty());
        chmod(&p.ssh_dir, 0o700);
        std::fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn fix_command_lists_every_path() {
        let v = vec![
            Violation { path: PathBuf::from("/h/.ssh"), mode: 0o755 },
            Violation { path: PathBuf::from("/h/.ssh/id"), mode: 0o644 },
        ];
        assert_eq!(fix_command(&v), "chmod go-rwx '/h/.ssh' '/h/.ssh/id'");
    }
}
