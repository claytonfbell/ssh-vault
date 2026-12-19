use crate::util::Paths;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct State {
    #[serde(default)]
    pub agent_pid: Option<u32>,
    pub watchdog_pid: Option<u32>,
    pub opened_at: u64,
    pub expires_at: u64,
    pub keys: Vec<String>,
}

fn yes() -> bool {
    true
}

#[derive(Serialize, Deserialize, Debug)]
pub struct Config {
    #[serde(default)]
    pub default_keys: Vec<String>,
    /// Start the dedicated confirm-per-use agent on every `open` (otherwise only with --agent)
    #[serde(default)]
    pub agent: bool,
    /// In agent mode, load keys with Apple's Keychain support so passphrases are asked for once
    #[serde(default = "yes")]
    pub keychain: bool,
}

impl Default for Config {
    fn default() -> Self {
        Config { default_keys: vec![], agent: false, keychain: true }
    }
}

pub fn read(p: &Paths) -> Result<Option<State>> {
    match std::fs::read(&p.state) {
        Ok(b) => Ok(Some(
            serde_json::from_slice(&b).context("state file is corrupt")?,
        )),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn write_private(path: &std::path::Path, data: &[u8]) -> Result<()> {
    let tmp = path.with_extension("tmp");
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)?;
    f.write_all(data)?;
    f.sync_all()?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

pub fn write(p: &Paths, s: &State) -> Result<()> {
    write_private(&p.state, &serde_json::to_vec_pretty(s)?)
}

pub fn clear(p: &Paths) {
    let _ = std::fs::remove_file(&p.state);
}

pub fn read_config(p: &Paths) -> Result<Config> {
    match std::fs::read(&p.config) {
        Ok(b) => serde_json::from_slice(&b).context("`config.json` is invalid"),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Config::default()),
        Err(e) => Err(e.into()),
    }
}

pub fn write_config(p: &Paths, c: &Config) -> Result<()> {
    write_private(&p.config, &serde_json::to_vec_pretty(c)?)
}
