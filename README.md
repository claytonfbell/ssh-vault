# ssh-vault

Keep `~/.ssh` (keys, config, known_hosts) inside an AES-256 encrypted disk image that is **closed by default**.
`ssh-vault open --ttl 10m` unlocks it for a short window and starts a dedicated `ssh-agent`;
`ssh-vault close` (or the timer) stops that agent and locks the vault again.

macOS only. Uses Apple's `hdiutil`, `ssh-agent`, `ssh-add` by absolute path.

## How it works

| State | `~/.ssh` | agent socket | keys |
|---|---|---|---|
| closed | empty, mode 0500 | none (`SSH_AUTH_SOCK` points at nothing) | not reachable |
| open | the vault, mounted there | `~/.ssh-vault/agent.sock` | loaded with `-c` (confirm each use) and `-t` (lifetime) |

* The vault lives at `~/.ssh-vault/vault.sparsebundle`; its passphrase is never stored (not in Keychain, not in args or env).
* A background watchdog (own session) closes everything at expiry, using the wall clock so sleep does not extend the window.
* Per-use confirmation uses a native macOS dialog (this Mac has no `ssh-askpass`); the agent is run with `SSH_ASKPASS_REQUIRE=force` because without it OpenSSH silently denies every confirm request.
* `open`, `init` and `migrate` refuse to run without an interactive terminal, so a background process or AI agent cannot unlock the vault by itself.

## Commands

```
ssh-vault doctor                 read-only audit (agents holding keys, UseKeychain, plaintext copies, unprotected keys)
ssh-vault migrate --dry-run      show what would move
ssh-vault migrate                copy ~/.ssh into a new vault, verify (sha256, mode, symlinks), set the original aside
ssh-vault init                   create an empty vault instead (fresh setup)
ssh-vault open --ttl 10m         unlock, start agent, load every private key in the vault
ssh-vault open --key NAME        load only the named key(s) (repeatable)
ssh-vault status
ssh-vault close [--force]
ssh-vault env                    prints: export SSH_AUTH_SOCK="~/.ssh-vault/agent.sock"
```

`--ttl` accepts `90s`, `10m`, `1h` (10 s to 8 h).

Which keys `open` loads: `--key` names if given; else `--all`; else `default_keys` from `~/.ssh-vault/config.json`
(also settable with `--default-key` on `init`/`migrate`); else **every private key** found at the top level of the vault.
All keys go to one `ssh-add` call, so keys that share a passphrase ask for it once. A key that fails to load
(wrong passphrase, unsupported format) is reported and skipped; `open` only fails if nothing loads.
Loading everything also loads old and passphrase-less keys, so prune the vault or use `--key` for tighter windows.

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
Do not reinstall or move the binary while a vault session is open (the agent calls it for confirmation prompts).

## Setup checklist

1. `ssh-vault doctor`, then fix what it reports.
2. Remove `UseKeychain yes` / `AddKeysToAgent` from `~/.ssh/config`; clear every regular agent with `ssh-add -D`.
3. `ssh-vault migrate --dry-run`, then `ssh-vault migrate`. The original is renamed `~/.ssh.pre-vault-<unix time>` and is never deleted by this tool.
4. Add `eval "$(ssh-vault env)"` to your shell profile (and set `SSH_AUTH_SOCK` the same way for GUI apps/launchd if needed).
5. Test: `ssh-vault open --key <name>`, ssh somewhere, `ssh-vault close`.
6. Deal with the backup and any plaintext copies `doctor` finds (old archives, keys in your home folder, backups).

## Limits (read these)

* While open, any process running as you can read the mounted files and use the agent socket (confirmation prompts and key passphrases are the guard). Use passphrases on every key.
* Closing does not end SSH sessions that are already established, and it cannot revoke a key you loaded into another agent.
* A same-user process can still replace this binary or your shell profile; this is not a defense against root or a fully compromised account.
* `close` fails if files in the vault are still open; `--force` detaches anyway (the watchdog forces after retries).
* `hdiutil` prints a deprecation warning pointing at `diskutil image`; it still works on current macOS.

## Development

```
cargo test            # unit tests
cargo build && ./tests/e2e.sh   # end-to-end in a throwaway HOME (needs /usr/bin/expect); never touches your real ~/.ssh
```

Debug builds only honor `SSH_VAULT_TEST_ASKPASS` (allow/deny) and `SSH_VAULT_ALLOW_NO_TTY`; release builds ignore both.
