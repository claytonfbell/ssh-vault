use crate::session::lock_empty_dir;
use crate::util::*;
use crate::{output, state, vault};
use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};
use std::io::{BufRead, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

const SKIP_TOP_LEVEL: &str = "agent";
const MIGRATE_BACK_MOUNTPOINT: &str = "migrate-back-mnt";
const MIGRATE_BACK_STAGING: &str = ".ssh-migrate-back-staging";
const MIGRATE_BACK_SKIP: &[&str] = &[
    SKIP_TOP_LEVEL,
    ".metadata_never_index",
    ".fseventsd",
    ".Spotlight-V100",
    ".Trashes",
    ".TemporaryItems",
    ".DocumentRevisions-V100",
    ".DS_Store",
];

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
    output::status(
        output::Level::Success,
        format!("Vault created at {}", p.image.display()),
    );
    output::status(
        output::Level::Locked,
        format!(
            "{} is now an empty locked folder; use `ssh-vault open` to unlock",
            p.ssh_dir.display()
        ),
    );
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

fn collect_from(dir: &Path, skip: impl Fn(&str) -> bool) -> Result<Vec<Entry>> {
    let mut v = Vec::new();
    for e in std::fs::read_dir(dir)? {
        let e = e?;
        let name = e.file_name().to_string_lossy().into_owned();
        if skip(&name) {
            continue;
        }
        let path = e.path();
        let bytes = dir_bytes(&path);
        v.push(Entry { path, name, bytes });
    }
    v.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(v)
}

fn collect(p: &Paths) -> Result<Vec<Entry>> {
    collect_from(&p.ssh_dir, |name| name == SKIP_TOP_LEVEL)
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
        .with_context(|| format!("missing in destination: {}", dst.display()))?;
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

fn require_vault_image(p: &Paths) -> Result<()> {
    let md = std::fs::symlink_metadata(&p.image)
        .with_context(|| format!("no vault found at {}", p.image.display()))?;
    if !md.is_dir() {
        bail!("vault image at {} is not a sparse-bundle directory", p.image.display());
    }
    Ok(())
}

fn require_vault_base(p: &Paths) -> Result<()> {
    let md = std::fs::symlink_metadata(&p.base)
        .with_context(|| format!("the ssh-vault directory is missing at {}", p.base.display()))?;
    if md.file_type().is_symlink() || !md.is_dir() {
        bail!("the ssh-vault path at {} must be a regular directory", p.base.display());
    }
    Ok(())
}

fn path_exists(path: &Path) -> Result<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

fn require_absent(path: &Path, description: &str) -> Result<()> {
    if path_exists(path)? {
        bail!(
            "{description} already exists at {}; inspect and remove it before retrying",
            path.display()
        );
    }
    Ok(())
}

fn ensure_vault_inactive(p: &Paths) -> Result<()> {
    if state::read(p)?.is_some() {
        bail!("a vault session is active; run `ssh-vault close` before migrating back");
    }
    if vault::find_mount(p)?.is_some() {
        bail!("the vault is mounted; run `ssh-vault close` before migrating back");
    }
    if path_exists(&p.sock)? {
        bail!(
            "a dedicated-agent socket still exists at {}; stop that agent and remove the socket before migrating back",
            p.sock.display()
        );
    }
    Ok(())
}

fn ensure_empty_ssh_dir(p: &Paths) -> Result<()> {
    let md = std::fs::symlink_metadata(&p.ssh_dir)
        .with_context(|| format!("{} must exist as an empty directory", p.ssh_dir.display()))?;
    if !md.is_dir() {
        bail!("{} must be a regular directory", p.ssh_dir.display());
    }
    if !is_empty_dir(&p.ssh_dir)? {
        bail!(
            "{} is not empty; move its files elsewhere first (migrate-back will not merge)",
            p.ssh_dir.display()
        );
    }
    Ok(())
}

fn remove_empty_dir(path: &Path) -> Result<()> {
    match std::fs::remove_dir(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

fn same_path(a: &Path, b: &Path) -> bool {
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(a), Ok(b)) => a == b,
        _ => a == b,
    }
}

fn remove_staging_dir(path: &Path) -> Result<()> {
    let md = match std::fs::symlink_metadata(path) {
        Ok(md) => md,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    if md.file_type().is_symlink() || !md.is_dir() {
        return std::fs::remove_file(path).map_err(Into::into);
    }
    make_staging_removable(path)?;
    std::fs::remove_dir_all(path)?;
    Ok(())
}

fn make_staging_removable(path: &Path) -> Result<()> {
    let md = std::fs::symlink_metadata(path)?;
    if md.file_type().is_symlink() || !md.is_dir() {
        return Ok(());
    }
    std::fs::set_permissions(
        path,
        std::fs::Permissions::from_mode(md.permissions().mode() | 0o700),
    )?;
    for e in std::fs::read_dir(path)? {
        make_staging_removable(&e?.path())?;
    }
    Ok(())
}

fn detach_migrate_back(p: &Paths, mountpoint: &Path) -> Result<()> {
    let Some(mount) = vault::find_mount(p)? else {
        return Ok(());
    };
    if let Some(actual) = &mount.mountpoint {
        if !same_path(actual, mountpoint) {
            bail!(
                "vault is mounted at {}; expected {}",
                actual.display(),
                mountpoint.display()
            );
        }
    }
    vault::detach_with_retry(p, &mount, false)
}

fn cleanup_failed_migrate_back(
    p: &Paths,
    mountpoint: &Path,
    staging: Option<&Path>,
    mut error: anyhow::Error,
) -> anyhow::Error {
    match detach_migrate_back(p, mountpoint) {
        Ok(()) => {
            if let Err(e) = remove_empty_dir(mountpoint) {
                error = error.context(format!(
                    "could not remove temporary mountpoint {}: {e}",
                    mountpoint.display()
                ));
            }
        }
        Err(e) => {
            error = error.context(format!(
                "could not detach the vault from {}: {e}; run `ssh-vault close` before retrying",
                mountpoint.display()
            ));
        }
    }
    if let Some(staging) = staging {
        if let Err(e) = remove_staging_dir(staging) {
            error = error.context(format!(
                "could not remove temporary plaintext copy at {}: {e}",
                staging.display()
            ));
        }
    }
    error
}

fn copy_and_verify(entries: &[Entry], staging: &Path, p: &Paths) -> Result<usize> {
    for e in entries {
        let status = command(CP, p)
            .arg("-a")
            .arg(&e.path)
            .arg(staging)
            .status()
            .with_context(|| format!("failed to copy {}", e.name))?;
        if !status.success() {
            bail!("copy failed for {}", e.name);
        }
    }
    let mut checked = 0;
    for e in entries {
        checked += verify(&e.path, &staging.join(&e.name))?;
    }
    Ok(checked)
}

fn confirm_migrate_back() -> Result<bool> {
    print!("Type 'yes' to restore ~/.ssh and permanently delete the encrypted vault: ");
    std::io::stdout().flush()?;
    let mut answer = String::new();
    std::io::stdin().lock().read_line(&mut answer)?;
    Ok(answer.trim() == "yes")
}

fn remove_file_if_present(path: &Path) -> Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

fn cleanup_vault_files(p: &Paths) -> Result<bool> {
    let state_tmp = p.state.with_extension("tmp");
    let config_tmp = p.config.with_extension("tmp");
    let files = [
        ("session state", &p.state),
        ("temporary session state", &state_tmp),
        ("agent socket", &p.sock),
        ("ssh-vault config", &p.config),
        ("temporary config", &config_tmp),
    ];
    let mut failures = Vec::new();
    for (description, path) in files {
        if let Err(e) = remove_file_if_present(path) {
            failures.push(format!("{description} at {}: {e}", path.display()));
        }
    }
    let base_removed = match remove_base_if_empty(p) {
        Ok(removed) => removed,
        Err(e) => {
            failures.push(format!("ssh-vault directory at {}: {e}", p.base.display()));
            false
        }
    };
    if !failures.is_empty() {
        bail!(
            "restored {} and removed the encrypted vault, but cleanup was incomplete: {}",
            p.ssh_dir.display(),
            failures.join("; ")
        );
    }
    Ok(base_removed)
}

fn remove_base_if_empty(p: &Paths) -> Result<bool> {
    let md = match std::fs::symlink_metadata(&p.base) {
        Ok(md) => md,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(true),
        Err(e) => return Err(e.into()),
    };
    if md.file_type().is_symlink() || !md.is_dir() {
        return Ok(false);
    }
    let mut entries = match std::fs::read_dir(&p.base) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(true),
        Err(e) => return Err(e.into()),
    };
    if entries.next().is_some() {
        return Ok(false);
    }
    match std::fs::remove_dir(&p.base) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::DirectoryNotEmpty => Ok(false),
        Err(e) => Err(e.into()),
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

    output::section("Migration preview");
    output::status(
        output::Level::Info,
        format!(
            "Will move into the vault ({} entries, {} KB, image size {size_mb} MB):",
            entries.len(),
            total / 1024
        ),
    );
    for e in &entries {
        println!("  - {}", e.name);
    }
    output::status(
        output::Level::Info,
        format!("Skipped {SKIP_TOP_LEVEL}/ (agent sockets)"),
    );
    if dry_run {
        output::status(
            output::Level::Success,
            "Dry run complete; nothing was changed",
        );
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
            bail!("{e}\nMigration aborted; your original {} is untouched", p.ssh_dir.display());
        }
    };

    let backup = p.home.join(format!(".ssh.pre-vault-{}", now()));
    std::fs::rename(&p.ssh_dir, &backup)?;
    std::fs::create_dir(&p.ssh_dir)?;
    lock_empty_dir(&p.ssh_dir)?;
    save_default_keys(p, default_keys)?;

    output::section("Migration complete");
    output::status(
        output::Level::Success,
        format!("Verified {checked} items (content hash, mode, symlinks)"),
    );
    output::status(
        output::Level::Info,
        format!("Original folder kept at {}", backup.display()),
    );
    output::status(
        output::Level::Success,
        format!("{} is now an empty locked folder", p.ssh_dir.display()),
    );
    output::section("Next steps (not done automatically)");
    println!("  1. Run `ssh-vault open --key <name>`, test an SSH login, then run `ssh-vault close`");
    println!("  2. Remove `UseKeychain yes` from the vaulted config; run `ssh-add -D` on your regular agents");
    println!("  3. Add `eval \"$(ssh-vault env)\"` to your shell profile");
    println!("  4. When satisfied, handle {} and other plaintext copies (see `ssh-vault doctor`)", backup.display());
    Ok(())
}

fn migrate_back_preflight(p: &Paths) -> Result<()> {
    require_vault_base(p)?;
    require_vault_image(p)?;
    ensure_vault_inactive(p)?;
    ensure_empty_ssh_dir(p)?;
    Ok(())
}

pub fn migrate_back(p: &Paths, dry_run: bool, yes: bool) -> Result<()> {
    migrate_back_preflight(p)?;
    require_tty("migrate-back")?;

    let mountpoint = p.base.join(MIGRATE_BACK_MOUNTPOINT);
    let staging = p.home.join(MIGRATE_BACK_STAGING);
    require_absent(&mountpoint, "temporary mountpoint")?;
    require_absent(&staging, "temporary restore directory")?;
    let mut mountpoint_builder = std::fs::DirBuilder::new();
    mountpoint_builder.mode(0o700);
    mountpoint_builder
        .create(&mountpoint)
        .with_context(|| format!("could not create temporary mountpoint {}", mountpoint.display()))?;
    if let Err(e) = std::fs::set_permissions(&mountpoint, std::fs::Permissions::from_mode(0o700)) {
        return Err(cleanup_failed_migrate_back(p, &mountpoint, None, e.into()));
    }

    if let Err(e) = vault::attach(p, &mountpoint) {
        return Err(cleanup_failed_migrate_back(p, &mountpoint, None, e));
    }
    let mounted_at = match vault::find_mount(p) {
        Ok(Some(m)) => match m.mountpoint {
            Some(actual) if same_path(&actual, &mountpoint) => actual,
            Some(actual) => {
                let e = anyhow::anyhow!("vault mounted at unexpected path {}", actual.display());
                return Err(cleanup_failed_migrate_back(p, &mountpoint, None, e));
            }
            None => {
                let e = anyhow::anyhow!("vault attached without a mountpoint");
                return Err(cleanup_failed_migrate_back(p, &mountpoint, None, e));
            }
        },
        Ok(None) => {
            let e = anyhow::anyhow!("vault did not mount at {}", mountpoint.display());
            return Err(cleanup_failed_migrate_back(p, &mountpoint, None, e));
        }
        Err(e) => return Err(cleanup_failed_migrate_back(p, &mountpoint, None, e)),
    };

    let entries = match collect_from(&mounted_at, |name| MIGRATE_BACK_SKIP.contains(&name)) {
        Ok(entries) => entries,
        Err(e) => return Err(cleanup_failed_migrate_back(p, &mountpoint, None, e)),
    };
    let total: u64 = entries.iter().map(|e| e.bytes).sum();
    output::section("Migrate-back preview");
    output::status(
        output::Level::Info,
        format!("Restore {} entries ({} KB) to {}:", entries.len(), total / 1024, p.ssh_dir.display()),
    );
    for e in &entries {
        println!("  - {}", e.name);
    }
    output::status(
        output::Level::Info,
        "Skipping the dedicated-agent directory and macOS volume metadata",
    );

    if dry_run {
        if let Err(e) = detach_migrate_back(p, &mountpoint) {
            return Err(cleanup_failed_migrate_back(p, &mountpoint, None, e));
        }
        remove_empty_dir(&mountpoint)
            .with_context(|| format!("could not remove temporary mountpoint {}", mountpoint.display()))?;
        output::status(output::Level::Success, "Dry run complete; nothing was changed");
        return Ok(());
    }

    let mut staging_builder = std::fs::DirBuilder::new();
    staging_builder.mode(0o700);
    if let Err(e) = staging_builder.create(&staging) {
        return Err(cleanup_failed_migrate_back(p, &mountpoint, None, e.into()));
    }
    if let Err(e) = std::fs::set_permissions(&staging, std::fs::Permissions::from_mode(0o700)) {
        return Err(cleanup_failed_migrate_back(p, &mountpoint, Some(&staging), e.into()));
    }
    let checked = match copy_and_verify(&entries, &staging, p) {
        Ok(checked) => checked,
        Err(e) => return Err(cleanup_failed_migrate_back(p, &mountpoint, Some(&staging), e)),
    };
    output::status(
        output::Level::Success,
        format!("Verified {checked} items (content hash, mode, symlinks)"),
    );

    if let Err(e) = detach_migrate_back(p, &mountpoint) {
        return Err(cleanup_failed_migrate_back(p, &mountpoint, Some(&staging), e));
    }
    if let Err(e) = remove_empty_dir(&mountpoint) {
        return Err(cleanup_failed_migrate_back(p, &mountpoint, Some(&staging), e));
    }

    output::status(
        output::Level::Warning,
        format!("A temporary plaintext copy is staged at {}", staging.display()),
    );
    let confirmed = if yes {
        true
    } else {
        match confirm_migrate_back() {
            Ok(confirmed) => confirmed,
            Err(e) => {
                return Err(cleanup_failed_migrate_back(
                    p,
                    &mountpoint,
                    Some(&staging),
                    e.into(),
                ));
            }
        }
    };
    if !confirmed {
        remove_staging_dir(&staging).with_context(|| {
            format!("restore canceled, but could not remove temporary copy {}", staging.display())
        })?;
        output::status(output::Level::Info, "Canceled; the encrypted vault is unchanged");
        return Ok(());
    }

    if let Err(e) = migrate_back_preflight(p) {
        return Err(cleanup_failed_migrate_back(p, &mountpoint, Some(&staging), e));
    }
    if let Err(e) = std::fs::remove_dir(&p.ssh_dir) {
        return Err(cleanup_failed_migrate_back(p, &mountpoint, Some(&staging), e.into()));
    }
    if let Err(e) = std::fs::rename(&staging, &p.ssh_dir) {
        let recreate = (|| -> Result<()> {
            std::fs::create_dir(&p.ssh_dir)?;
            lock_empty_dir(&p.ssh_dir)
        })();
        if let Err(recreate_error) = recreate {
            bail!(
                "could not install restored files at {}: {e}; could not recreate the empty locked directory: {recreate_error}. The verified copy remains at {} and the vault remains at {}",
                p.ssh_dir.display(),
                staging.display(),
                p.image.display()
            );
        }
        bail!(
            "could not install restored files at {}: {e}. The empty locked directory was recreated; the verified copy remains at {} and the vault remains at {}",
            p.ssh_dir.display(),
            staging.display(),
            p.image.display()
        );
    }

    ensure_vault_inactive(p)
        .context("restored ~/.ssh, but a vault session became active; leaving the encrypted bundle in place")?;
    require_vault_image(p)
        .context("restored ~/.ssh, but the encrypted image is no longer available")?;
    std::fs::remove_dir_all(&p.image).with_context(|| {
        format!(
            "restored {} successfully, but could not remove the encrypted vault at {}; inspect it before retrying",
            p.ssh_dir.display(),
            p.image.display()
        )
    })?;
    let base_removed = cleanup_vault_files(p)?;

    output::status(
        output::Level::Success,
        format!("Restored {} as a normal SSH directory", p.ssh_dir.display()),
    );
    output::status(output::Level::Locked, "Removed the encrypted vault and ssh-vault configuration");
    output::status(
        output::Level::Warning,
        "Existing ~/.ssh.pre-vault-* backups were left untouched; review them separately",
    );
    output::status(
        output::Level::Info,
        "Remove `eval \"$(ssh-vault env)\"` from your shell profile if you added it",
    );
    if !base_removed {
        output::status(
            output::Level::Info,
            format!("Left {} because it contains other files", p.base.display()),
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn temp_path(label: &str) -> PathBuf {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("ssh-vault-{label}-{}-{nonce}", std::process::id()))
    }

    #[test]
    fn staging_cleanup_handles_read_only_directories() {
        let staging = temp_path("readonly");
        let nested = staging.join("private").join("nested");
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::write(nested.join("key"), "test").unwrap();
        std::fs::set_permissions(
            staging.join("private"),
            std::fs::Permissions::from_mode(0o500),
        )
        .unwrap();

        remove_staging_dir(&staging).unwrap();

        assert!(!staging.exists());
    }

    #[test]
    fn staging_cleanup_does_not_follow_symlinks() {
        let staging = temp_path("symlink");
        let external = temp_path("external");
        std::fs::create_dir(&staging).unwrap();
        std::fs::create_dir(&external).unwrap();
        let keep = external.join("keep");
        std::fs::write(&keep, "do not delete").unwrap();
        symlink(&external, staging.join("external-link")).unwrap();

        remove_staging_dir(&staging).unwrap();

        assert!(keep.exists());
        std::fs::remove_dir_all(external).unwrap();
    }
}
