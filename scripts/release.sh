#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: ./scripts/release.sh [--dry-run] [--yes] [--skip-e2e]

Build and publish the version declared in Cargo.toml. The matching release notes
must already be present in CHANGELOG.md.

  --dry-run   Run checks and package assets, but do not tag, push, or publish
  --yes       Skip the final typed confirmation
  --skip-e2e  Skip ./tests/e2e.sh (unit tests and release build still run)
  -h, --help  Show this help
EOF
}

fail() {
  printf 'release: %s\n' "$*" >&2
  exit 1
}

DRY_RUN=0
ASSUME_YES=0
SKIP_E2E=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run) DRY_RUN=1 ;;
    --yes) ASSUME_YES=1 ;;
    --skip-e2e) SKIP_E2E=1 ;;
    -h|--help) usage; exit 0 ;;
    *) fail "unknown option: $1" ;;
  esac
  shift
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$REPO_ROOT"

if [[ "$(uname -s)" != "Darwin" ]]; then
  fail "release assets are built for macOS; run this script on a Mac"
fi

case "$(uname -m)" in
  arm64|aarch64) ARCH=arm64 ;;
  x86_64|amd64) ARCH=x86_64 ;;
  *) fail "unsupported macOS architecture: $(uname -m)" ;;
esac

for command_name in awk cargo git grep mktemp shasum tar uname; do
  command -v "$command_name" >/dev/null 2>&1 || fail "required command not found: $command_name"
done

VERSION="$(awk '
  /^\[package\]$/ { in_package = 1; next }
  /^\[/ { if (in_package) exit; in_package = 0 }
  in_package && $1 == "version" { gsub(/"/, "", $3); print $3; exit }
' Cargo.toml)"
if [[ ! "$VERSION" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]]; then
  fail "Cargo.toml must declare a stable X.Y.Z package version (got: ${VERSION:-empty})"
fi

TAG="v$VERSION"
if [[ ! -f CHANGELOG.md ]]; then
  fail "CHANGELOG.md is missing"
fi
if ! grep -Eq "^## \\[$VERSION\\] - [0-9]{4}-[0-9]{2}-[0-9]{2}$" CHANGELOG.md; then
  fail "CHANGELOG.md needs a '## [$VERSION] - YYYY-MM-DD' section"
fi

BRANCH="$(git branch --show-current)"
if [[ "$BRANCH" != "main" ]]; then
  fail "release from main only (current branch: ${BRANCH:-detached HEAD})"
fi
if [[ -n "$(git status --porcelain --untracked-files=all)" ]]; then
  fail "working tree is not clean; commit or remove changes before releasing"
fi
git remote get-url origin >/dev/null 2>&1 || fail "git remote 'origin' is not configured"
if [[ "$DRY_RUN" -ne 1 ]]; then
  command -v gh >/dev/null 2>&1 || fail "required command not found: gh"
  gh auth status >/dev/null 2>&1 || fail "GitHub CLI is not authenticated; run 'gh auth login'"
fi

HEAD_COMMIT="$(git rev-parse HEAD)"
if ! REMOTE_MAIN_REFS="$(git ls-remote --heads origin refs/heads/main)"; then
  fail "could not inspect origin/main"
fi
REMOTE_MAIN_COMMIT="$(printf '%s\n' "$REMOTE_MAIN_REFS" | awk '$2 == "refs/heads/main" { print $1; exit }')"

LOCAL_TAG_OBJECT=""
if git show-ref --verify --quiet "refs/tags/$TAG"; then
  LOCAL_TAG_OBJECT="$(git rev-parse "refs/tags/$TAG")"
  if [[ "$(git cat-file -t "refs/tags/$TAG")" != "tag" ]]; then
    fail "local $TAG is not an annotated tag; inspect it manually (the script will not replace tags)"
  fi
  LOCAL_TAG_COMMIT="$(git rev-parse "$TAG^{commit}")"
  if [[ "$LOCAL_TAG_COMMIT" != "$HEAD_COMMIT" ]]; then
    fail "local $TAG points to a different commit; inspect it manually"
  fi
fi

if ! REMOTE_TAG_REFS="$(git ls-remote --tags origin "refs/tags/$TAG" "refs/tags/$TAG^{}")"; then
  fail "could not inspect origin tag $TAG"
fi
REMOTE_TAG_OBJECT="$(printf '%s\n' "$REMOTE_TAG_REFS" | awk -v ref="refs/tags/$TAG" '$2 == ref { print $1; exit }')"
REMOTE_TAG_PEELED="$(printf '%s\n' "$REMOTE_TAG_REFS" | awk -v ref="refs/tags/$TAG^{}" '$2 == ref { print $1; exit }')"
RECOVER_RELEASE=0

if [[ -n "$REMOTE_TAG_OBJECT" ]]; then
  if [[ -z "$REMOTE_TAG_PEELED" ]]; then
    fail "origin already has lightweight tag $TAG; inspect it manually (releases require an annotated tag)"
  fi
  if [[ "$REMOTE_TAG_PEELED" != "$HEAD_COMMIT" ]]; then
    fail "origin $TAG points to a different commit; inspect it manually"
  fi
  if [[ -n "$LOCAL_TAG_OBJECT" && "$LOCAL_TAG_OBJECT" != "$REMOTE_TAG_OBJECT" ]]; then
    fail "local and remote $TAG objects differ; refusing to overwrite a tag"
  fi

  if [[ "$DRY_RUN" -ne 1 ]] && gh release view "$TAG" >/dev/null 2>&1; then
    printf 'GitHub release %s already exists; leaving it unchanged.\n' "$TAG"
    gh release view "$TAG"
    exit 0
  fi
  RECOVER_RELEASE=1
fi

if [[ "$RECOVER_RELEASE" -eq 0 && -n "$REMOTE_MAIN_COMMIT" && "$REMOTE_MAIN_COMMIT" != "$HEAD_COMMIT" ]]; then
  if ! git cat-file -e "$REMOTE_MAIN_COMMIT^{commit}" 2>/dev/null || \
    ! git merge-base --is-ancestor "$REMOTE_MAIN_COMMIT" "$HEAD_COMMIT"; then
    fail "origin/main has commits not contained in local main; fetch and reconcile before releasing"
  fi
fi

TMP_ROOT="${TMPDIR:-/tmp}"
TMP_DIR="$(mktemp -d "${TMP_ROOT%/}/ssh-vault-release.XXXXXX")"
trap 'rm -rf "$TMP_DIR"' EXIT
NOTES_FILE="$TMP_DIR/release-notes.md"
awk -v heading="## [$VERSION] - " '
  index($0, heading) == 1 { in_section = 1; next }
  in_section && /^## \[/ { exit }
  in_section { print }
' CHANGELOG.md > "$NOTES_FILE"
if ! grep -q '[^[:space:]]' "$NOTES_FILE"; then
  fail "the CHANGELOG.md section for $VERSION is empty"
fi

ARCHIVE_NAME="ssh-vault-$TAG-macos-$ARCH.tar.gz"
CHECKSUM_NAME="$ARCHIVE_NAME.sha256"
ARCHIVE_PATH="$REPO_ROOT/dist/$ARCHIVE_NAME"
CHECKSUM_PATH="$REPO_ROOT/dist/$CHECKSUM_NAME"

printf 'Release preflight passed\n'
printf '  version: %s\n  branch:  %s\n  commit:  %s\n  assets:  %s, %s\n' \
  "$VERSION" "$BRANCH" "$HEAD_COMMIT" "$ARCHIVE_NAME" "$CHECKSUM_NAME"
if [[ "$RECOVER_RELEASE" -eq 1 ]]; then
  printf '  mode:    inspect or publish the GitHub release for the already-pushed tag\n'
fi

printf '\n== Tests ==\n'
cargo test --locked
printf '\n== Debug build ==\n'
cargo build --locked
if [[ "$SKIP_E2E" -eq 1 ]]; then
  printf '\nSkipping end-to-end tests (--skip-e2e).\n'
else
  [[ -x /usr/bin/expect ]] || fail "/usr/bin/expect is required for end-to-end tests (or pass --skip-e2e)"
  printf '\n== End-to-end tests ==\n'
  ./tests/e2e.sh
fi

printf '\n== Release build ==\n'
cargo build --release --locked
[[ -x target/release/ssh-vault ]] || fail "release binary was not created"

printf '\n== Package assets ==\n'
mkdir -p dist
tar -czf "$ARCHIVE_PATH" -C target/release ssh-vault
(
  cd dist
  shasum -a 256 "$ARCHIVE_NAME" > "$CHECKSUM_NAME"
)
printf 'Created %s\nCreated %s\n' "$ARCHIVE_PATH" "$CHECKSUM_PATH"

if [[ "$DRY_RUN" -eq 1 ]]; then
  printf '\nDry run complete; no tag, push, or GitHub release was created.\n'
  if [[ "$RECOVER_RELEASE" -eq 1 ]]; then
    printf 'A real run would inspect the existing GitHub release for %s and create it only if missing.\n' "$TAG"
  else
    printf 'A real run would create/push %s, push main, and publish the release.\n' "$TAG"
  fi
  printf 'Review the assets, then run ./scripts/release.sh to publish interactively.\n'
  exit 0
fi

if [[ "$ASSUME_YES" -ne 1 ]]; then
  [[ -t 0 ]] || fail "run from an interactive terminal, or pass --yes to skip the final confirmation"
  printf '\nType yes to tag, push, and publish %s: ' "$TAG"
  IFS= read -r answer || answer=""
  if [[ "$answer" != "yes" ]]; then
    printf 'Canceled; no tag, push, or GitHub release was created. Assets remain in dist/.\n'
    exit 0
  fi
fi

if [[ "$RECOVER_RELEASE" -eq 1 ]]; then
  printf '\nRetrying GitHub release creation for existing tag %s.\n' "$TAG"
else
  if [[ -z "$LOCAL_TAG_OBJECT" ]]; then
    git tag -a "$TAG" -m "ssh-vault $TAG"
  fi
  git push origin main
  git push origin "$TAG"
fi

gh release create "$TAG" "$ARCHIVE_PATH" "$CHECKSUM_PATH" \
  --title "ssh-vault $TAG" \
  --notes-file "$NOTES_FILE" \
  --verify-tag

printf '\nPublished %s with %s and %s.\n' "$TAG" "$ARCHIVE_NAME" "$CHECKSUM_NAME"
