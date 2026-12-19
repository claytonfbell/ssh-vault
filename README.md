# ssh-vault

Keep `~/.ssh` (keys, config, known_hosts) inside an AES-256 encrypted disk image that is **closed by default**.

```
ssh-vault open     # asks for the vault password, mounts the image at ~/.ssh
ssh-vault close    # unmounts it; ~/.ssh is empty again
```

While open, `ssh`, `git`, `scp` and everything else work exactly as before (your config, `UseKeychain`, and
Keychain-stored passphrases all keep working). A timer (default 10 minutes, `--ttl 8h` for a workday) locks it again
automatically. macOS only; uses Apple's `hdiutil`, `ssh-agent`, `ssh-add` by absolute path.

## How it works

| State | `~/.ssh` | keys |
|---|---|---|
| closed | empty, mode 0500 | not reachable |
| open | the vault, mounted there | normal ssh behaviour |

* The vault lives at `~/.ssh-vault/vault.sparsebundle`. Its password is never stored (not in Keychain, not in args or env).
* A background watchdog (own session) closes everything at expiry, using the wall clock so sleep does not extend the window.
* `close` is meant to always close: it removes the vault's keys from your regular ssh-agents, tries a normal unmount,
  and if something is still using the vault (a shell `cd`'d into `~/.ssh`, an editor, ...) it lists those processes and
  forces the unmount. Use `--graceful` to refuse instead of forcing. The timer is only cancelled once the vault is really
  unmounted, so a busy vault can never be left open without a timer. The watchdog also forces at expiry.
* `open`, `init` and `migrate` refuse to run without an interactive terminal, so a background process or AI agent cannot unlock the vault by itself.

## Optional: dedicated agent with confirm-per-use

`ssh-vault open --agent` (or `--key NAME`, `--all`) also starts a private `ssh-agent` on `~/.ssh-vault/agent.sock`
that asks for confirmation (a native macOS dialog) on every key use and drops the keys at expiry. Point `SSH_AUTH_SOCK`
at it (`eval "$(ssh-vault env)"`) for the processes you want to use it; it does not stop programs that read key files directly.

Which keys it loads: `--key` names if given; else `--all`; else `default_keys` from `~/.ssh-vault/config.json`; else every
private key found at the top level of the vault. All keys go to one `ssh-add` call; a key that fails to load is reported
and skipped. Keys are loaded with `--apple-use-keychain`, so a passphrase is asked for once per key and then comes from
your Keychain (opt out with `--no-keychain` or `"keychain": false`). Set `"agent": true` in config.json to make agent mode the default.

## Commands

```
ssh-vault doctor                 read-only audit (agents holding keys, UseKeychain, plaintext copies, unprotected keys)
ssh-vault migrate --dry-run      show what would move
ssh-vault migrate                copy ~/.ssh into a new vault, verify (sha256, mode, symlinks), set the original aside
ssh-vault init                   create an empty vault instead (fresh setup)
ssh-vault open [--ttl 10m]       mount the vault at ~/.ssh
ssh-vault open --agent [--key NAME]... [--all] [--no-keychain]   also start the confirm-per-use agent
ssh-vault status
ssh-vault close [--force | --graceful]
ssh-vault env                    prints: export SSH_AUTH_SOCK="~/.ssh-vault/agent.sock" (agent mode only)
```

`--ttl` accepts `90s`, `10m`, `1h` (10 s to 8 h).

## Install

Quick (per-user; `~/.cargo/bin` must be on your `PATH`):

```
cargo install --path . --locked
```

Tamper-resistant (root-owned binary, recommended): anything running as you can overwrite a binary in `~/.cargo/bin`
(or in a user-writable `/usr/local/bin`), and a swapped binary could skip the confirmation prompt.

```
cargo build --release
sudo install -m 755 -o root -g wheel target/release/ssh-vault /usr/local/bin/ssh-vault
```

Check that nothing earlier on your `PATH` shadows it (`which -a ssh-vault`), and remove any `~/.cargo/bin/ssh-vault` copy.
This raises the bar against casual or accidental tampering; it is not a defense against root or a fully compromised account.
Do not reinstall or move the binary while a vault session is open (agent mode calls it for confirmation prompts).

## Setup checklist

1. `ssh-vault doctor`, then fix what it reports.
2. `ssh-vault migrate --dry-run`, then `ssh-vault migrate`. The original is renamed `~/.ssh.pre-vault-<unix time>` and is never deleted by this tool.
3. Test: `ssh-vault open`, ssh somewhere, `ssh-vault close`.
4. Deal with the backup and any plaintext copies `doctor` finds (old archives, keys in your home folder, backups).
5. Optionally clear regular agents (`ssh-add -D`) once; after that `close` keeps them clean.

## Limits (read these)

* While open, any process running as you can read the mounted files, and (with `UseKeychain yes`) use the Keychain-stored
  passphrases. The protection is that the window is short and explicit; use passphrases on every key and keep the
  window small.
* Closing does not end SSH sessions that are already established, and it cannot revoke a key you loaded into an agent
  that is not reachable (other users, other sessions with their own agent socket).
* `close` forcing the unmount can interrupt a program that is mid-write inside the vault (rare: config/known_hosts updates).
* A same-user process can still replace this binary or your shell profile; this is not a defense against root or a fully compromised account.
* Mounting and unmounting use `diskutil image attach` / `diskutil eject` (Apple deprecated the `hdiutil` equivalents).
  Creating the sparse-bundle image (`init`/`migrate`, one time) still uses `hdiutil create` because `diskutil image create`
  cannot make sparse bundles; its deprecation notice is hidden.

## Development

```
cargo test            # unit tests
cargo build && ./tests/e2e.sh   # end-to-end in a throwaway HOME (needs /usr/bin/expect); never touches your real ~/.ssh
```

Debug builds only honor `SSH_VAULT_TEST_ASKPASS` (allow/deny) and `SSH_VAULT_ALLOW_NO_TTY`; release builds ignore both.
