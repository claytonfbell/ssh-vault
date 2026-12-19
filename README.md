# ssh-vault

[![Release](https://img.shields.io/github/v/release/claytonfbell/ssh-vault)](https://github.com/claytonfbell/ssh-vault/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Keep `~/.ssh` (keys, config, known_hosts) inside an AES-256 encrypted disk image that is **closed by default**.

```bash
ssh-vault open     # asks for the vault password, mounts the image at ~/.ssh
ssh-vault close    # unmounts it; ~/.ssh is empty again
```

While open, `ssh`, `git`, `scp` and everything else work exactly as before (your config, `UseKeychain`, and
Keychain-stored passphrases all keep working). A timer (default 10 minutes, `--ttl 8h` for a workday) locks it again
automatically. macOS only; uses Apple's `hdiutil`, `ssh-agent`, `ssh-add` by absolute path.

## How it works

| State  | `~/.ssh`         | Key access          |
|--------|------------------|---------------------|
| closed | Empty, mode 0500 | Not reachable       |
| open   | Vault mounted    | Normal SSH behavior |

* **Vault and password:** The encrypted image lives at `~/.ssh-vault/vault.sparsebundle`. The
  password is never stored—not in Keychain, command-line arguments, or the environment.
* **Automatic locking:** A watchdog runs in its own session and closes the vault at expiry. It
  uses the wall clock, so sleep does not extend the open window.
* **Reliable close:** `close` removes the vault's keys from regular SSH agents and tries a normal
  unmount. If a process is still using the vault (for example, a shell in `~/.ssh` or an editor),
  it lists the blockers and forces the unmount. Use `--graceful` to refuse instead. The timer is
  canceled only after the vault is unmounted; the watchdog also forces a close at expiry.
* **Interactive unlock:** `open`, `init`, `migrate`, and `migrate-back` require an interactive
  terminal, so a background process or AI agent cannot unlock the vault by itself.

## Optional: confirm-per-use agent

`ssh-vault open --agent` (or `--key NAME`, `--all`) starts a private `ssh-agent` at
`~/.ssh-vault/agent.sock`. It asks for confirmation in a native macOS dialog every time a key is
used and drops the keys at expiry.

Point `SSH_AUTH_SOCK` at the private agent for the processes that should use it:

```bash
eval "$(ssh-vault env)"
```

The agent does not prevent programs from reading key files directly. Key selection takes precedence
in this order: `--key`, `--all`, `default_keys` from `~/.ssh-vault/config.json`, then every private
key at the top level of the vault. Keys are loaded in one `ssh-add` call; failures are reported and
skipped. By default, passphrases are requested once per key and stored in Keychain (`--no-keychain`
or `"keychain": false` opts out). Set `"agent": true` in `config.json` to make agent mode the
default.

## Commands

| Command                            | Purpose                                                     |
|------------------------------------|-------------------------------------------------------------|
| `ssh-vault doctor`                 | Audit permissions, agents, SSH config, plaintext copies, and key safety. |
| `ssh-vault migrate --dry-run`      | Preview migration of `~/.ssh`.                              |
| `ssh-vault migrate`                | Copy and verify `~/.ssh`; keep the original as backup.      |
| `ssh-vault migrate-back --dry-run` | Preview restoring the vault to `~/.ssh`.                    |
| `ssh-vault migrate-back [--yes]`   | Restore `~/.ssh` and remove the vault after verification.   |
| `ssh-vault init`                   | Create an empty vault.                                      |
| `ssh-vault open [--ttl 10m]`       | Mount the vault at `~/.ssh`.                                |
| `ssh-vault open --agent`           | Start a confirm-per-use agent.                              |
| `ssh-vault status`                 | Show whether the vault is open.                             |
| `ssh-vault close`                  | Close the vault; optionally use `--force` or `--graceful`.  |
| `ssh-vault env`                    | Print the agent-mode `SSH_AUTH_SOCK` export.                |

`--ttl` accepts values such as `90s`, `10m`, and `1h` (from 10 seconds to 8 hours).

### Permission check

`init`, `migrate`, `migrate-back`, `open`, and `status` refuse to run if `~/.ssh-vault`, its
`state.json`, `config.json`, or `agent.sock`, `~/.ssh`, or a private key in `~/.ssh` is accessible by
group or others. In a terminal you are offered an automatic fix; otherwise run the printed command
yourself, for example `chmod go-rwx ~/.ssh ~/.ssh/id_ed25519`. `close`, `env`, and `doctor` always run.

## Install

### Install from a release

Download the `.tar.gz` and matching `.sha256` file for your Mac's architecture from the
[GitHub Releases page](https://github.com/claytonfbell/ssh-vault/releases). Verify the archive and
extract it:

```bash
shasum -a 256 -c ssh-vault-vX.Y.Z-macos-<arch>.tar.gz.sha256
tar -xzf ssh-vault-vX.Y.Z-macos-<arch>.tar.gz
```

Release binaries are unsigned and not notarized. If Gatekeeper blocks the binary and you trust the
download, remove its quarantine attribute:

```bash
xattr -d com.apple.quarantine ssh-vault
```

Install it root-owned, as described below:

```bash
sudo install -m 755 -o root -g wheel ssh-vault /usr/local/bin/ssh-vault
```

Building from source is the recommended option if you prefer not to use a prebuilt binary.

### Per-user install

Quick to install; `~/.cargo/bin` must be on your `PATH`:

```bash
cargo install --path . --locked
```

### Root-owned install (recommended)

Anything running as you can overwrite a binary in `~/.cargo/bin` or a user-writable
`/usr/local/bin`. A replaced binary could skip the confirmation prompt, so install a root-owned
copy:

From OpenCode, use `/install` to display the command for you to run in your terminal.

```bash
cargo build --release
sudo install -m 755 -o root -g wheel target/release/ssh-vault /usr/local/bin/ssh-vault
```

Check that nothing earlier on your `PATH` shadows it with `which -a ssh-vault`, and remove any
`~/.cargo/bin/ssh-vault` copy. A root-owned binary raises the bar against casual or accidental
tampering, but does not defend against root or a fully compromised account. Do not reinstall or
move the binary while a vault session is open; agent mode calls it for confirmation prompts.

## Setup checklist

1. Run `ssh-vault doctor` and fix anything it reports.
2. Preview with `ssh-vault migrate --dry-run`, then run `ssh-vault migrate`. The original becomes
   `~/.ssh.pre-vault-<unix time>` and is never deleted by this tool.
3. Test the setup: run `ssh-vault open`, make an SSH connection, then run `ssh-vault close`.
4. Review the backup and any plaintext copies reported by `doctor` (such as old archives or keys
   elsewhere in your home folder).
5. Optionally clear regular agents once with `ssh-add -D`; after that, `close` keeps them clean.

## Leaving ssh-vault

1. Preview the restore:

   ```bash
   ssh-vault migrate-back --dry-run
   ```

   This mounts the vault to inspect its contents, so it still requires an interactive terminal and
   the vault password. It makes no lasting changes.

2. Restore the files:

   ```bash
   ssh-vault migrate-back
   ```

   The command verifies the copied contents, modes, and symlinks, then asks you to type `yes`
   before deleting the encrypted sparse bundle. `--yes` skips only this final confirmation; it does
   not bypass the terminal or password prompts.

> **Safety and cleanup:** `~/.ssh` must exist as an empty directory, and the vault must be closed
> with no dedicated-agent socket remaining. The command will not merge files. It skips the agent
> directory and macOS volume metadata, removes vault-owned config, state, and socket files, and
> removes `~/.ssh-vault` only if it is empty.
>
> Existing `~/.ssh.pre-vault-*` backups are never touched; review and handle those plaintext copies
> separately. If you added `eval "$(ssh-vault env)"` to your shell profile, remove it.

## Limits (read these)

* **While open:** Any process running as you can read the mounted files and, with `UseKeychain yes`,
  use Keychain-stored passphrases. Keep the open window short and use passphrases on every key.
* **Existing sessions and agents:** Closing does not end established SSH sessions or revoke keys
  held by an agent the tool cannot reach (for example, another user's agent or another session's
  socket).
* **Forced close:** Forcing an unmount can interrupt a program writing inside the vault, such as an
  update to `config` or `known_hosts`.
* **Same-user tampering:** A process running as you can still replace this binary or your shell
  profile. This is not a defense against root or a fully compromised account.
* **macOS tools:** Mounting and unmounting use `diskutil image attach` and `diskutil eject` (Apple
  deprecated the `hdiutil` equivalents). Creating a sparse bundle for `init` or `migrate` still
  uses `hdiutil create`, because `diskutil image create` cannot create sparse bundles; its
  deprecation notice is hidden.

## Development

```bash
cargo test
cargo build && ./tests/e2e.sh  # Uses a throwaway HOME; needs /usr/bin/expect
```

Debug builds only honor `SSH_VAULT_TEST_ASKPASS` (allow/deny) and `SSH_VAULT_ALLOW_NO_TTY`; release builds ignore both.

## Releasing

Use the OpenCode `/release` command to choose a version, prepare the changelog and package version,
commit those changes locally, and dry-run the release build and packaging steps. The command does
not publish.

To publish from a clean `main` checkout on macOS, run:

```bash
./scripts/release.sh
```

The script runs unit and end-to-end tests, builds the release binary, and creates a macOS tarball
and SHA-256 checksum under `dist/`. It then asks you to type `yes` before creating the annotated
tag, pushing `main` and the tag to `origin`, and publishing the GitHub release. Use `--dry-run` to
build and package without publishing, `--skip-e2e` to omit the end-to-end suite, or `--yes` to skip
the final confirmation.

Publishing requires `gh` to be installed and authenticated with `gh auth login`. The dry-run does
not require GitHub authentication. Release binaries are unsigned and not notarized; building from
source remains the recommended installation path.

## License

This project is licensed under the [MIT License](LICENSE).
