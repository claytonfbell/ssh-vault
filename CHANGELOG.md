# Changelog

All notable changes to this project are documented here.

## [Unreleased]

## [0.3.2] - 2026-12-22

### Fixed

- `close` no longer hangs when an ssh-agent socket (such as a stale or unresponsive one under `~/.ssh/agent`) never answers; each agent is given 3 seconds before it is skipped.

## [0.3.1] - 2026-12-19

### Changed

- Replace the info and warning icons with double-width emoji (🔵, 🟡) so status lines align with the other icons.
- Capitalize status labels and values, `doctor` messages, and error messages consistently, and print errors as `❌ Error:`.

## [0.3.0] - 2026-12-19

### Added

- Refuse to run `init`, `migrate`, `migrate-back`, `open` and `status` while `~/.ssh-vault`, its
  state/config/socket files, `~/.ssh`, or private keys in `~/.ssh` are accessible by group or others.
  On a terminal the error offers to fix them (`chmod go-rwx`) and always prints the equivalent command;
  `close`, `env`, `doctor` and the watchdog are never blocked.
- `ssh-vault doctor` reports non-compliant permissions as failures and shows the fix command.

## [0.2.1] - 2026-12-19

### Added

- Add release and license badges to the README.

### Changed

- Remove the redundant information emoji from the automatic-lock timer message while keeping its clock.

## [0.2.0] - 2026-12-19

### Added

- Add `ssh-vault migrate-back` to preview and restore vault contents, verify the copy, and require
  typed confirmation before removing the encrypted bundle (`--yes` skips only that confirmation).
- Add end-to-end coverage for restore safety checks, verification, confirmation, and cleanup.
- Add a release script and an OpenCode `/release` command to prepare a versioned release and
  dry-run the build and packaging steps.
- Add an OpenCode `/install` command to display the root-owned install command.
- Document checksum verification and installation of prebuilt release archives.

### Changed

- Add styled CLI help and status output, including lock/unlock indicators and a clock for the timer.
- Refresh the README with clearer command and workflow documentation and Bash-highlighted examples.

## [0.1.0] - 2026-12-18

### Added

- Add a closed-by-default, AES-256 sparse-bundle vault for `~/.ssh`, with timed open/close and a
  watchdog.
- Add `doctor`, `init`, and `migrate` commands, plus setup and installation guidance.
- Add an optional confirm-per-use SSH agent with key selection and macOS Keychain support.
- Add status and shell-environment commands and a throwaway-`HOME` end-to-end test suite.

### Changed

- Make `open` mount-only by default; starting the dedicated agent is opt-in.
- Make `close` evict vault keys from reachable agents and force an unmount when busy by default;
  `--graceful` opts out of forcing.
- Use `diskutil image attach` and `diskutil eject` for mounting and unmounting.

### Fixed

- Preserve changes made inside the mounted vault across close/open cycles.
- Prevent inherited file descriptors from keeping watchdog and agent processes attached to callers.
