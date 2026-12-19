use crate::session::lock_empty_dir;
use crate::util::*;
use crate::{state, vault};
use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

const SKIP_TOP_LEVEL: &str = "agent";

fn finalize_volume(root: &Path) -> Result<()> {
    std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o700))?;
    let _ = std::fs::File::create(root.join(".metadata_never_index"));
    Ok(())
}

fn save_default_keys(p: &Paths, keys: Vec<String>) -> Result<()> {
    if keys.is_empty() {
        return Ok(());
    }
    let mut c = state::read_config(p)?;
    c.default_keys = keys;
    state::write_config(p, &c)
}

pub fn init(p: &Paths, default_keys: Vec<String>) -> Result<()> {
    require_tty("init")?;
    if p.image.exists() {
        bail!("a vault already exists at {}", p.image.display());
    }
    match std::fs::symlink_metadata(&p.ssh_dir) {
        Ok(m) if m.is_dir() && is_empty_dir(&p.ssh_dir)? => {}
        Ok(m) if m.is_dir() => {
            bail!("{} has files in it; use `ssh-vault migrate` to move them in", p.ssh_dir.display())
        }
        Ok(_) => bail!("{} exists and is not a directory", p.ssh_dir.display()),
        Err(_) => std::fs::create_dir(&p.ssh_dir)?,
    }
    vault::create(p, 64)?;
    let r = (|| -> Result<()> {
        vault::attach(p, &p.ssh_dir)?;
        finalize_volume(&p.ssh_dir)?;
        let m = vault::find_mount(p)?.context("vault did not mount")?;
        vault::detach_with_retry(p, &m, false)?;
        lock_empty_dir(&p.ssh_dir)
    })();
    if let Err(e) = r {
        if let Ok(Some(m)) = vault::find_mount(p) {
            let _ = vault::detach_with_retry(p, &m, true);
        }
        let _ = std::fs::remove_dir_all(&p.image);
        return Err(e);
    }
    save_default_keys(p, default_keys)?;
    println!("vault created at {}", p.image.display());
    println!("{} is now an empty locked folder; use `ssh-vault open` to unlock", p.ssh_dir.display());
    Ok(())
}

struct Entry {
    path: PathBuf,
    name: String,
    bytes: u64,
}

fn dir_bytes(p: &Path) -> u64 {
    let Ok(md) = std::fs::symlink_metadata(p) else { return 0 };
    if md.is_dir() {
        std::fs::read_dir(p)
            .map(|rd| rd.flatten().map(|e| dir_bytes(&e.path())).sum())
            .unwrap_or(0)
    } else {
        md.len()
    }
}

fn collect(p: &Paths) -> Result<Vec<Entry>> {
    let mut v = Vec::new();
    for e in std::fs::read_dir(&p.ssh_dir)? {
        let e = e?;
        let name = e.file_name().to_string_lossy().into_owned();
        if name == SKIP_TOP_LEVEL {
            continue;
        }
        let path = e.path();
        let bytes = dir_bytes(&path);
        v.push(Entry { path, name, bytes });
    }
    v.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(v)
}

fn sha(p: &Path) -> Result<Vec<u8>> {
    let mut h = Sha256::new();
    let mut f = std::fs::File::open(p)?;
    std::io::copy(&mut f, &mut h)?;
    Ok(h.finalize().to_vec())
}

fn verify(src: &Path, dst: &Path) -> Result<usize> {
    let sm = std::fs::symlink_metadata(src)?;
    let dm = std::fs::symlink_metadata(dst)
        .with_context(|| format!("missing in vault: {}", dst.display()))?;
    if sm.file_type().is_symlink() {
        if !dm.file_type().is_symlink() || std::fs::read_link(src)? != std::fs::read_link(dst)? {
            bail!("symlink differs: {}", src.display());
        }
        return Ok(1);
    }
    if (sm.mode() & 0o7777) != (dm.mode() & 0o7777) {
        bail!("mode differs: {}", src.display());
    }
    if sm.is_dir() {
        let mut n = 1;
        for e in std::fs::read_dir(src)? {
            let e = e?;
            n += verify(&e.path(), &dst.join(e.file_name()))?;
        }
        Ok(n)
    } else if sm.is_file() {
        if sm.len() != dm.len() || sha(src)? != sha(dst)? {
            bail!("content differs: {}", src.display());
        }
        Ok(1)
    } else {
        Ok(0)
    }
}

pub fn migrate(p: &Paths, dry_run: bool, default_keys: Vec<String>) -> Result<()> {
    let md = std::fs::symlink_metadata(&p.ssh_dir)
        .with_context(|| format!("{} does not exist", p.ssh_dir.display()))?;
    if !md.is_dir() {
        bail!("{} is not a regular directory", p.ssh_dir.display());
    }
    if p.image.exists() {
        bail!("a vault already exists at {}", p.image.display());
    }
    if vault::find_mount(p)?.is_some() || state::read(p).unwrap_or(None).is_some() {
        bail!("a vault session is active");
    }
    let entries = collect(p)?;
    if entries.is_empty() {
        bail!("{} is empty; use `ssh-vault init` instead", p.ssh_dir.display());
    }
    let total: u64 = entries.iter().map(|e| e.bytes).sum();
    let size_mb = (total * 4 / (1 << 20) + 64).max(128);

    println!("will move into the vault ({} entries, {} KB, image size {size_mb} MB):", entries.len(), total / 1024);
    for e in &entries {
        println!("  {}", e.name);
    }
    println!("skipped: {SKIP_TOP_LEVEL}/ (agent sockets)");
    if dry_run {
        println!("dry run: nothing was changed");
        return Ok(());
    }
    require_tty("migrate")?;

    let tmp_mnt = p.base.join("migrate-mnt");
    p.ensure_base()?;
    std::fs::create_dir_all(&tmp_mnt)?;
    std::fs::set_permissions(&tmp_mnt, std::fs::Permissions::from_mode(0o700))?;

    vault::create(p, size_mb)?;
    let r = (|| -> Result<usize> {
        vault::attach(p, &tmp_mnt)?;
        for e in &entries {
            let status = command(CP, p).arg("-a").arg(&e.path).arg(&tmp_mnt).status()?;
            if !status.success() {
                bail!("copy failed for {}", e.name);
            }
        }
        let mut checked = 0;
        for e in &entries {
            checked += verify(&e.path, &tmp_mnt.join(&e.name))?;
        }
        finalize_volume(&tmp_mnt)?;
        Ok(checked)
    })();
    let detach_res = match vault::find_mount(p)? {
        Some(m) => vault::detach_with_retry(p, &m, false),
        None => Ok(()),
    };
    let _ = std::fs::remove_dir(&tmp_mnt);

    let checked = match (r, detach_res) {
        (Ok(n), Ok(())) => n,
        (r, d) => {
            if let Ok(Some(m)) = vault::find_mount(p) {
                let _ = vault::detach_with_retry(p, &m, true);
            }
            let _ = std::fs::remove_dir_all(&p.image);
            let e = r.err().or(d.err()).unwrap();
            bail!("{e}\nmigration aborted; your original {} is untouched", p.ssh_dir.display());
        }
    };

    let backup = p.home.join(format!(".ssh.pre-vault-{}", now()));
    std::fs::rename(&p.ssh_dir, &backup)?;
    std::fs::create_dir(&p.ssh_dir)?;
    lock_empty_dir(&p.ssh_dir)?;
    save_default_keys(p, default_keys)?;

    println!("verified {checked} items (content hash, mode, symlinks)");
    println!("original folder kept at {}", backup.display());
    println!("{} is now an empty locked folder", p.ssh_dir.display());
    println!();
    println!("next steps (not done automatically):");
    println!("  1. ssh-vault open --key <name>, test an ssh login, then ssh-vault close");
    println!("  2. remove `UseKeychain yes` from the vaulted config; run `ssh-add -D` on your regular agents");
    println!("  3. add `eval \"$(ssh-vault env)\"` to your shell profile");
    println!("  4. when satisfied, handle {} and other plaintext copies (see `ssh-vault doctor`)", backup.display());
    Ok(())
}
