mod agent;
mod askpass;
mod doctor;
mod output;
mod permissions;
mod session;
mod setup;
mod state;
mod util;
mod vault;

use anyhow::Result;
use clap::builder::styling::{AnsiColor, Color, Style, Styles};
use clap::{Parser, Subcommand};
use util::{Paths, DEFAULT_TTL};

const HELP_STYLES: Styles = Styles::styled()
    .header(Style::new().fg_color(Some(Color::Ansi(AnsiColor::Cyan))).bold())
    .usage(Style::new().fg_color(Some(Color::Ansi(AnsiColor::Magenta))).bold())
    .literal(Style::new().fg_color(Some(Color::Ansi(AnsiColor::Green))).bold())
    .placeholder(Style::new().fg_color(Some(Color::Ansi(AnsiColor::Yellow))));

#[derive(Parser)]
#[command(
    name = "ssh-vault",
    version,
    about = "Keep ~/.ssh in an encrypted image that is only open for a short, explicit window",
    styles = HELP_STYLES
)]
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
    /// Restore the vault to ~/.ssh and remove the encrypted bundle after verification
    MigrateBack {
        /// Show what would be restored without changing files
        #[arg(long)]
        dry_run: bool,
        /// Skip the final confirmation (still prompts for the vault password)
        #[arg(long)]
        yes: bool,
    },
    /// 🔓 Mount the vault at ~/.ssh until the timer expires or you run `close`
    Open {
        /// How long it stays open (10s to 8h)
        #[arg(long, default_value = DEFAULT_TTL)]
        ttl: String,
        /// Also start the dedicated confirm-per-use agent and load keys into it
        #[arg(long)]
        agent: bool,
        /// With the agent: key file name inside the vault (repeatable; implies --agent)
        #[arg(long = "key")]
        keys: Vec<String>,
        /// With the agent: load every private key in the vault (implies --agent)
        #[arg(long, conflicts_with = "keys")]
        all: bool,
        /// With the agent: do not use the macOS Keychain for key passphrases
        #[arg(long)]
        no_keychain: bool,
    },
    /// 🔒 Unmount the vault, stop any agent, and remove its keys from your regular agents
    Close {
        /// Skip the retries and force the unmount immediately
        #[arg(long)]
        force: bool,
        /// Never force: fail if something is still using the vault
        #[arg(long, conflicts_with = "force")]
        graceful: bool,
    },
    /// Show whether the vault is open
    Status,
    /// Print the SSH_AUTH_SOCK export for your shell profile
    Env,
    #[command(hide = true)]
    Watchdog,
}

/// Descriptors inherited from the caller (e.g. a pipe from `out=$(ssh-vault open)`) must not leak into
/// the long-lived watchdog/agent, or the caller would wait for them until the vault expires.
fn mark_inherited_fds_cloexec() {
    for fd in 3..1024 {
        unsafe {
            let fl = libc::fcntl(fd, libc::F_GETFD);
            if fl >= 0 {
                libc::fcntl(fd, libc::F_SETFD, fl | libc::FD_CLOEXEC);
            }
        }
    }
}

fn main() {
    mark_inherited_fds_cloexec();
    if std::env::var_os("SSH_VAULT_ASKPASS_MODE").is_some() {
        std::process::exit(askpass::run());
    }
    if let Err(e) = run() {
        output::error(format!("{e:#}"));
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    let p = Paths::new()?;
    if !matches!(cli.cmd, Cmd::Doctor | Cmd::Close { .. } | Cmd::Env | Cmd::Watchdog) {
        permissions::enforce(&p)?;
    }
    match cli.cmd {
        Cmd::Doctor => doctor::run(&p),
        Cmd::Init { default_keys } => setup::init(&p, default_keys),
        Cmd::Migrate { dry_run, default_keys } => setup::migrate(&p, dry_run, default_keys),
        Cmd::MigrateBack { dry_run, yes } => setup::migrate_back(&p, dry_run, yes),
        Cmd::Open { ttl, agent, keys, all, no_keychain } => {
            session::open(&p, &ttl, session::OpenOpts { keys, all, agent, no_keychain })
        }
        Cmd::Close { force, graceful } => {
            session::close(&p, &session::CloseOpts { force_now: force, graceful })
        }
        Cmd::Status => session::status(&p),
        Cmd::Env => {
            println!("export SSH_AUTH_SOCK=\"{}\"", p.sock.display());
            Ok(())
        }
        Cmd::Watchdog => session::watchdog(&p),
    }
}
