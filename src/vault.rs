use crate::util::*;
use anyhow::{bail, Context, Result};
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::process::Stdio;

#[derive(Debug)]
pub struct Mount {
    pub mountpoint: Option<PathBuf>,
    pub dev: Option<String>,
}

impl Mount {
    pub fn detach_target(&self) -> Option<String> {
        self.mountpoint
            .as_ref()
            .map(|m| m.to_string_lossy().into_owned())
            .or_else(|| self.dev.clone())
    }
}

pub fn find_mount(p: &Paths) -> Result<Option<Mount>> {
    let Ok(image) = std::fs::canonicalize(&p.image) else {
        return Ok(None);
    };
    let out = command(HDIUTIL, p)
        .args(["info", "-plist"])
        .output()
        .context("failed to run hdiutil info")?;
    if !out.status.success() {
        bail!("hdiutil info failed");
    }
    let v = plist::Value::from_reader(Cursor::new(out.stdout)).context("bad hdiutil plist")?;
    let images = v
        .as_dictionary()
        .and_then(|d| d.get("images"))
        .and_then(|i| i.as_array())
        .cloned()
        .unwrap_or_default();
    for img in images {
        let Some(d) = img.as_dictionary() else { continue };
        let Some(path) = d.get("image-path").and_then(|v| v.as_string()) else {
            continue;
        };
        let same = std::fs::canonicalize(path)
            .map(|c| c == image)
            .unwrap_or(false);
        if !same {
            continue;
        }
        let ents = d
            .get("system-entities")
            .and_then(|e| e.as_array())
            .cloned()
            .unwrap_or_default();
        let mut mountpoint = None;
        let mut dev = None;
        for e in &ents {
            let Some(ed) = e.as_dictionary() else { continue };
            if dev.is_none() {
                dev = ed
                    .get("dev-entry")
                    .and_then(|v| v.as_string())
                    .map(String::from);
            }
            if mountpoint.is_none() {
                mountpoint = ed
                    .get("mount-point")
                    .and_then(|v| v.as_string())
                    .map(PathBuf::from);
            }
        }
        return Ok(Some(Mount { mountpoint, dev }));
    }
    Ok(None)
}

pub fn create(p: &Paths, size_mb: u64) -> Result<()> {
    use std::io::IsTerminal;
    p.ensure_base()?;
    let pass_flag = if std::io::stdin().is_terminal() {
        "-agentpass"
    } else {
        "-stdinpass"
    };
    let status = command(HDIUTIL, p)
        .args(["create", "-type", "SPARSEBUNDLE", "-fs", "APFS"])
        .args(["-encryption", "AES-256", "-volname", "ssh-vault"])
        .arg("-size")
        .arg(format!("{size_mb}m"))
        .arg(pass_flag)
        .arg(&p.image)
        .stdin(Stdio::inherit())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .status()
        .context("failed to run hdiutil create")?;
    if !status.success() {
        bail!("hdiutil create failed");
    }
    Ok(())
}

pub fn attach(p: &Paths, mountpoint: &Path) -> Result<()> {
    let status = command(HDIUTIL, p)
        .args(["attach", "-stdinpass", "-owners", "on", "-nobrowse"])
        .arg("-mountpoint")
        .arg(mountpoint)
        .arg(&p.image)
        .stdin(Stdio::inherit())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .status()
        .context("failed to run hdiutil attach")?;
    if !status.success() {
        bail!("could not unlock and mount the vault");
    }
    Ok(())
}

pub fn detach(p: &Paths, target: &str, force: bool) -> Result<()> {
    let mut c = command(HDIUTIL, p);
    c.arg("detach").arg(target);
    if force {
        c.arg("-force");
    }
    let out = c.output().context("failed to run hdiutil detach")?;
    if !out.status.success() {
        bail!(
            "hdiutil detach failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

pub fn detach_with_retry(p: &Paths, m: &Mount, force: bool) -> Result<()> {
    let Some(target) = m.detach_target() else {
        return Ok(());
    };
    let mut last = None;
    for _ in 0..3 {
        match detach(p, &target, false) {
            Ok(()) => return Ok(()),
            Err(e) => last = Some(e),
        }
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
    if force {
        return detach(p, &target, true);
    }
    Err(last.unwrap())
}
