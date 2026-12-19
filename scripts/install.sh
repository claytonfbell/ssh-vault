#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: ./scripts/install.sh

Build ssh-vault in release mode and install it as a root-owned binary at
/usr/local/bin/ssh-vault. Prompts for your password via sudo.

  -h, --help  Show this help
EOF
}

fail() {
  printf 'install: %s\n' "$*" >&2
  exit 1
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    -h|--help) usage; exit 0 ;;
    *) fail "unknown option: $1" ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$REPO_ROOT"

cargo build --release
sudo install -m 755 -o root -g wheel target/release/ssh-vault /usr/local/bin/ssh-vault
