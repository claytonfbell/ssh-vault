#!/bin/bash
# End-to-end test against a throwaway HOME. Never touches your real ~/.ssh.
# Needs macOS (hdiutil, ssh-agent) and /usr/bin/expect. Build first: cargo build
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="$ROOT/target/debug/ssh-vault"
BASE="${TMPDIR:-/tmp}"
export HOME="$(mktemp -d "${BASE%/}/svh.XXXX")"
export SSH_VAULT_TEST_ASKPASS=allow
PW="test-vault-pw"
PASS=0; FAIL=0

check() { # description, command...
  local d="$1"; shift
  if "$@" >/dev/null 2>&1; then echo "PASS $d"; PASS=$((PASS+1)); else echo "FAIL $d"; FAIL=$((FAIL+1)); fi
}
not() { ! "$@"; }

cleanup() {
  "$BIN" close --force >/dev/null 2>&1
  rm -rf "$HOME"
}
trap cleanup EXIT

# drive an interactive command: password prompts answered via expect
export E2E_PW="$PW"
run_pty() { # cmd args...
  /usr/bin/expect -f "$ROOT/tests/drive.exp" "$@"
}

mkdir -p "$HOME/.ssh/agent"
ssh-keygen -q -t ed25519 -N "" -C test-plain -f "$HOME/.ssh/id_plain"
ssh-keygen -q -t ed25519 -N "$PW" -C test-enc -f "$HOME/.ssh/id_enc"
printf 'Host *\n  UseKeychain yes\n' > "$HOME/.ssh/config"
printf 'example ssh-ed25519 AAAA\n' > "$HOME/.ssh/known_hosts"
ln -s /nonexistent/target "$HOME/.ssh/id_link"
cp "$HOME/.ssh/id_plain" "$HOME/id_rsa"

echo "== doctor (before)"
"$BIN" doctor | grep -E 'UseKeychain|NO passphrase|plaintext|symlink' 
check "doctor flags UseKeychain" bash -c "'$BIN' doctor | grep -q UseKeychain"
check "doctor flags no-passphrase key" bash -c "'$BIN' doctor | grep -q 'NO passphrase'"
check "doctor flags plaintext copy" bash -c "'$BIN' doctor | grep -q 'plaintext key material'"

echo "== migrate"
check "dry-run changes nothing" bash -c "'$BIN' migrate --dry-run && test ! -e '$HOME/.ssh-vault/vault.sparsebundle'"
check "migrate succeeds" run_pty "$BIN" migrate --default-key id_plain
check "original kept as backup" bash -c "ls -d '$HOME'/.ssh.pre-vault-* >/dev/null"
check "~/.ssh is empty when closed" bash -c "test -z \"\$(ls -A '$HOME/.ssh')\""
check "closed: no key visible" not test -e "$HOME/.ssh/id_plain"
check "closed: no socket" not test -e "$HOME/.ssh-vault/agent.sock"

echo "== open"
check "open succeeds" run_pty "$BIN" open --ttl 30s
check "vault mounted: key visible" test -f "$HOME/.ssh/id_plain"
check "owner/mode preserved" bash -c "test \"\$(stat -f %Lp '$HOME/.ssh/id_plain')\" = 600"
check "agent socket live" test -S "$HOME/.ssh-vault/agent.sock"
check "agent holds key" bash -c "SSH_AUTH_SOCK='$HOME/.ssh-vault/agent.sock' ssh-add -l | grep -q test-plain"
check "status says OPEN" bash -c "'$BIN' status | grep -q OPEN"
check "open twice refused" not run_pty "$BIN" open
echo test > "$HOME/msg.txt"
check "agent can sign (confirm allowed)" bash -c "SSH_AUTH_SOCK='$HOME/.ssh-vault/agent.sock' ssh-keygen -Y sign -U -f '$HOME/.ssh/id_plain.pub' -n t '$HOME/msg.txt'"
"$BIN" close >/dev/null 2>&1
SSH_VAULT_TEST_ASKPASS=deny run_pty "$BIN" open --ttl 30s >/dev/null 2>&1
rm -f "$HOME/msg.txt.sig"
check "agent refuses signing when confirm denied" not bash -c "SSH_AUTH_SOCK='$HOME/.ssh-vault/agent.sock' ssh-keygen -Y sign -U -f '$HOME/.ssh/id_plain.pub' -n t '$HOME/msg.txt'"
check "no signature written when denied" not test -e "$HOME/msg.txt.sig"

echo "== close"
check "close succeeds" "$BIN" close
check "vault unmounted" bash -c "test -z \"\$(ls -A '$HOME/.ssh')\""
check "socket removed" not test -e "$HOME/.ssh-vault/agent.sock"
check "status says CLOSED" bash -c "'$BIN' status | grep -q CLOSED"

echo "== expiry via watchdog"
export SSH_VAULT_TEST_ASKPASS=allow
check "open 10s" run_pty "$BIN" open --ttl 10s
sleep 16
check "expired: vault locked" bash -c "test -z \"\$(ls -A '$HOME/.ssh')\""
check "expired: socket gone" not test -e "$HOME/.ssh-vault/agent.sock"
check "expired: state cleared" not test -e "$HOME/.ssh-vault/state.json"

echo "== encrypted key prompts for passphrase"
check "open with encrypted key" run_pty "$BIN" open --ttl 30s --key id_enc
check "agent holds encrypted key" bash -c "SSH_AUTH_SOCK='$HOME/.ssh-vault/agent.sock' ssh-add -l | grep -q test-enc"
"$BIN" close >/dev/null 2>&1

echo "== open with no key names loads every key"
check "--all loads both keys" run_pty "$BIN" open --ttl 30s --all
check "agent holds 2 identities" bash -c "test \"\$(SSH_AUTH_SOCK='$HOME/.ssh-vault/agent.sock' ssh-add -l | wc -l)\" -eq 2"
check "dangling symlink and .pub files not treated as keys" bash -c "! SSH_AUTH_SOCK='$HOME/.ssh-vault/agent.sock' ssh-add -l | grep -qi 'id_link'"
"$BIN" close >/dev/null 2>&1
rm -f "$HOME/.ssh-vault/config.json"
check "bare open (no config) loads both keys" run_pty "$BIN" open --ttl 30s
check "agent holds 2 identities again" bash -c "test \"\$(SSH_AUTH_SOCK='$HOME/.ssh-vault/agent.sock' ssh-add -l | wc -l)\" -eq 2"
check "--all conflicts with --key" not "$BIN" open --all --key id_plain
"$BIN" close >/dev/null 2>&1

echo
echo "passed $PASS, failed $FAIL"
[ "$FAIL" -eq 0 ]
