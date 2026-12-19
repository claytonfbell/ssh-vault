---
description: Choose a release version, prepare its changelog, and dry-run the release
---

Prepare a release for this repository. The user must choose the version through an explicit prompt; arguments are only candidate input, never approval. This command may create a local release-preparation commit, then runs the release script in dry-run mode. It must never create a tag, push to any remote, or upload a GitHub release. The user runs `./scripts/release.sh` from their terminal to publish.

Optional arguments: `$ARGUMENTS`. A version such as `0.2.0` may be supplied as a suggested candidate. `--skip-e2e` may be supplied to skip the end-to-end suite during the final dry-run. Always ask the user to choose a version even if one was supplied.

Read-only context gathered when the command is invoked:

- Package version: !`awk '/^\[package\]$/{p=1;next} /^\[/{p=0} p && $1=="version"{gsub(/"/,"",$3);print $3;exit}' Cargo.toml`
- Current branch: !`git branch --show-current`
- Working tree: !`git status --short`
- Origin configured: !`git remote get-url origin >/dev/null 2>&1 && printf 'yes\n' || printf 'no\n'`
- Latest local tag: !`git describe --tags --abbrev=0 2>/dev/null || printf 'none\n'`
- Commits since the latest tag (or recent history if there is no tag): !`tag=$(git describe --tags --abbrev=0 2>/dev/null || true); if [ -n "$tag" ]; then git log --oneline "$tag"..HEAD; else git log --oneline -10; fi`
- Current `[Unreleased]` entries: !`awk '/^## \[Unreleased\]/{show=1;next} /^## \[/{if(show)exit} show{print}' CHANGELOG.md`
- Today's date: !`date +%F`

Follow this process:

1. Stop unless the current branch is `main`, the worktree is clean, `origin` is configured, and `scripts/release.sh` exists. If any check fails, explain it and stop without editing or committing. Do not show `gh auth status` output; the release script checks it quietly.
2. Recommend a version using the current package version and changes since the latest tag. Before `1.0.0`, recommend the next minor version for new features or behavior changes, or the next patch version for fixes only; offer the other bump as an alternative. Offer `1.0.0` only if the user asks for the stable major release. At or after `1.0.0`, follow SemVer and offer patch, minor, and major candidates as appropriate. Include a supplied version candidate if valid.
3. Use the `question` tool to ask the user to choose the release version. Put the recommended version first and label it `(Recommended)`. The question tool adds a free-form answer option. Do not infer approval from `$ARGUMENTS`.
4. Validate the chosen version as stable `X.Y.Z`. It must be greater than the current Cargo version, except the current version may be used for a first release if no local or remote tag exists for it. Check local tags and use read-only `git ls-remote --tags origin` for the matching remote tag; never create or modify a tag. If the answer is invalid, already released, or not a permitted bump, explain and ask again.
5. Draft the exact changelog update. If `[Unreleased]` has content, move its entries under `## [X.Y.Z] - YYYY-MM-DD` and add a new, empty `[Unreleased]` section above it. If the selected version already has an untagged section for a first release, merge the Unreleased entries into that section and update its date instead of creating a duplicate. If `[Unreleased]` is empty, draft notes from the commits since the latest tag in the existing `Added`, `Changed`, and `Fixed` style. Show the proposed update and use the `question` tool to get approval before writing it.
6. After changelog approval, update `CHANGELOG.md` and the package `version` in `Cargo.toml`. Run `cargo build` to refresh `Cargo.lock`, then `cargo build --locked` and `git diff --check`. If validation fails, stop and report the error; do not discard edits.
7. Review the exact diff and make a local commit containing only `Cargo.toml`, `Cargo.lock`, and `CHANGELOG.md`, with message `Prepare X.Y.Z release`. If there is nothing to commit, do not create an empty commit. Do not amend or rewrite earlier commits.
8. Run `./scripts/release.sh --dry-run`, adding `--skip-e2e` only if the user supplied that option. Otherwise let the script run its end-to-end suite. A dry-run runs checks, builds and packages assets, but must not tag, push, or upload.
9. Report the dry-run result and asset names, then give the exact command for the user to publish from their terminal: `./scripts/release.sh` (or `./scripts/release.sh --skip-e2e` if requested). Do not pass `--yes`; preserve the script's typed confirmation prompt. If any step fails, report the state accurately and never reset, revert, or remove user changes.
