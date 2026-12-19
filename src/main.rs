mod agent;
mod askpass;
mod doctor;
mod session;
mod setup;
mod state;
mod util;
mod vault;

use anyhow::Result;
use clap::{Parser, Subcommand};
use util::{Paths, DEFAULT_TTL};

#[derive(Parser)]
#[command(name = "ssh-vault", version, about = "Keep ~/.ssh in an encrypted image that is only open for a short, explicit window")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Read-only audit: loaded agents, auto-loading config, plaintext key copies
    Doctor,
    /// Create an empty encrypted vault and an empty locked ~/.ssh
    Init {
        /// Key file name to load by default (repeatable)
        #[arg(long = "default-key")]
        default_keys: Vec<String>,
    },
    /// Copy ~/.ssh into a new vault, verify it, and set the original aside (never deleted)
    Migrate {
        #[arg(long)]
        dry_run: bool,
        #[arg(long = "default-key")]
        default_keys: Vec<String>,
    },
    /// Unlock the vault, start a temporary agent, and load keys for a limited time
    Open {
        #[arg(long, default_value = DEFAULT_TTL)]
        ttl: String,
        /// Key file name inside the vault (repeatable). Default: config.json default_keys, else every key
        #[arg(long = "key")]
        keys: Vec<String>,
        /// Load every private key in the vault, ignoring default_keys
        #[arg(long, conflicts_with = "keys")]
        all: bool,
    },
    /// Stop the agent and lock the vault
    Close {
        /// Detach even if files are still open
        #[arg(long)]
        force: bool,
    },
    /// Show whether the vault is open
    Status,
    /// Print the SSH_AUTH_SOCK export for your shell profile
    Env,
    #[command(hide = true)]
    Watchdog,
}

fn main() {
    if std::env::var_os("SSH_VAULT_ASKPASS_MODE").is_some() {
        std::process::exit(askpass::run());
    }
    if let Err(e) = run() {
        eprintln!("error: {e:#}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    let p = Paths::new()?;
    match cli.cmd {
        Cmd::Doctor => doctor::run(&p),
        Cmd::Init { default_keys } => setup::init(&p, default_keys),
        Cmd::Migrate { dry_run, default_keys } => setup::migrate(&p, dry_run, default_keys),
        Cmd::Open { ttl, keys, all } => session::open(&p, &ttl, keys, all),
        Cmd::Close { force } => session::close(&p, force),
        Cmd::Status => session::status(&p),
        Cmd::Env => {
            println!("export SSH_AUTH_SOCK=\"{}\"", p.sock.display());
            Ok(())
        }
        Cmd::Watchdog => session::watchdog(&p),
    }
}
