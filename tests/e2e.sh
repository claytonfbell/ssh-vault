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
MOUT=$(run_pty "$BIN" migrate --default-key id_plain 2>&1); MRC=$?
check "migrate succeeds" test $MRC -eq 0
check "no deprecation warning from migrate" bash -c '! printf "%s" "$1" | grep -qi deprecated' _ "$MOUT"
check "original kept as backup" bash -c "ls -d '$HOME'/.ssh.pre-vault-* >/dev/null"
check "~/.ssh is empty when closed" bash -c "test -z \"\$(ls -A '$HOME/.ssh')\""
check "closed: no key visible" not test -e "$HOME/.ssh/id_plain"
check "closed: no socket" not test -e "$HOME/.ssh-vault/agent.sock"

echo "== open (mount only, the default)"
OOUT=$(run_pty "$BIN" open --ttl 60s 2>&1); ORC=$?
check "open succeeds" test $ORC -eq 0
check "no deprecation warning from open" bash -c '! printf "%s" "$1" | grep -qi deprecated' _ "$OOUT"
check "password is not echoed by open" bash -c '! printf "%s" "$1" | grep -q "$2"' _ "$OOUT" "$PW"
check "vault mounted at ~/.ssh: key visible" test -f "$HOME/.ssh/id_plain"
check "mode preserved" bash -c "test \"\$(stat -f %Lp '$HOME/.ssh/id_plain')\" = 600"
check "no agent started" not test -e "$HOME/.ssh-vault/agent.sock"
check "status says OPEN, mount only" bash -c "'$BIN' status | grep -q 'OPEN' && '$BIN' status | grep -q 'mount only'"
check "open twice refused" not run_pty "$BIN" open

echo "== changes made while open persist across close/open"
echo "persisted-content" > "$HOME/.ssh/newfile"
echo "# added while open" >> "$HOME/.ssh/config"
mkdir "$HOME/.ssh/subdir" && echo nested > "$HOME/.ssh/subdir/n.txt"
chmod 640 "$HOME/.ssh/newfile"
"$BIN" close >/dev/null 2>&1
check "closed: new file not visible" not test -e "$HOME/.ssh/newfile"
run_pty "$BIN" open --ttl 60s >/dev/null 2>&1
check "new file persisted" bash -c "test \"\$(cat '$HOME/.ssh/newfile')\" = persisted-content"
check "edit to existing file persisted" bash -c "tail -1 '$HOME/.ssh/config' | grep -q 'added while open'"
check "new directory persisted" bash -c "test \"\$(cat '$HOME/.ssh/subdir/n.txt')\" = nested"
check "permissions persisted" bash -c "test \"\$(stat -f %Lp '$HOME/.ssh/newfile')\" = 640"

echo "== close evicts vault keys from regular agents"
"$BIN" close >/dev/null 2>&1
/usr/bin/ssh-agent -a "$HOME/reg.sock" >/dev/null
run_pty "$BIN" open --ttl 60s >/dev/null 2>&1
SSH_AUTH_SOCK="$HOME/reg.sock" ssh-add "$HOME/.ssh/id_plain" >/dev/null 2>&1
check "key is in the regular agent while open" bash -c "SSH_AUTH_SOCK='$HOME/reg.sock' ssh-add -l | grep -q test-plain"
SSH_AUTH_SOCK="$HOME/reg.sock" "$BIN" close >/dev/null 2>&1
check "regular agent no longer holds the key after close" not bash -c "SSH_AUTH_SOCK='$HOME/reg.sock' ssh-add -l | grep -q test-plain"
check "~/.ssh empty after close" bash -c "test -z \"\$(ls -A '$HOME/.ssh')\""
pkill -f "ssh-agent -a $HOME/reg.sock"

echo "== close while something is sitting inside ~/.ssh (your bug)"
run_pty "$BIN" open --ttl 120s >/dev/null 2>&1
( cd "$HOME/.ssh" && exec sleep 300 ) & SLEEPER=$!
sleep 1
check "--graceful refuses while busy" not "$BIN" close --graceful
check "...and keeps the timer + state (still protected)" test -f "$HOME/.ssh-vault/state.json"
check "...and the vault is still mounted" test -f "$HOME/.ssh/id_plain"
COUT=$("$BIN" close 2>&1); CRC=$?
check "default close forces it shut" test $CRC -eq 0
check "close names what was holding it" bash -c 'printf "%s" "$1" | grep -q "in use by"' _ "$COUT"
check "no deprecation warning from close" bash -c '! printf "%s" "$1" | grep -qi deprecated' _ "$COUT"
check "~/.ssh is empty again" bash -c "test -z \"\$(ls -A '$HOME/.ssh')\""
check "state cleared" not test -e "$HOME/.ssh-vault/state.json"
kill $SLEEPER 2>/dev/null

echo "== expiry via watchdog (mount only), even while busy"
run_pty "$BIN" open --ttl 10s >/dev/null 2>&1
( cd "$HOME/.ssh" && exec sleep 300 ) & SLEEPER=$!
sleep 22
check "expired: vault locked despite busy shell" bash -c "test -z \"\$(ls -A '$HOME/.ssh')\""
check "expired: state cleared" not test -e "$HOME/.ssh-vault/state.json"
kill $SLEEPER 2>/dev/null

echo "== dedicated agent mode (--agent): confirm-per-use"
printf '{"keychain": false}' > "$HOME/.ssh-vault/config.json"
check "open --agent succeeds" run_pty "$BIN" open --ttl 60s --agent --key id_plain
check "agent socket live" test -S "$HOME/.ssh-vault/agent.sock"
check "agent holds key" bash -c "SSH_AUTH_SOCK='$HOME/.ssh-vault/agent.sock' ssh-add -l | grep -q test-plain"
echo test > "$HOME/msg.txt"
check "agent can sign (confirm allowed)" bash -c "SSH_AUTH_SOCK='$HOME/.ssh-vault/agent.sock' ssh-keygen -Y sign -U -f '$HOME/.ssh/id_plain.pub' -n t '$HOME/msg.txt'"
"$BIN" close >/dev/null 2>&1
check "close removed the socket" not test -e "$HOME/.ssh-vault/agent.sock"
SSH_VAULT_TEST_ASKPASS=deny run_pty "$BIN" open --ttl 60s --agent --key id_plain >/dev/null 2>&1
rm -f "$HOME/msg.txt.sig"
check "agent refuses signing when confirm denied" not bash -c "SSH_AUTH_SOCK='$HOME/.ssh-vault/agent.sock' ssh-keygen -Y sign -U -f '$HOME/.ssh/id_plain.pub' -n t '$HOME/msg.txt'"
check "no signature written when denied" not test -e "$HOME/msg.txt.sig"
"$BIN" close >/dev/null 2>&1
export SSH_VAULT_TEST_ASKPASS=allow

echo "== --all / bare agent open loads every key (Keychain disabled)"
check "--all loads both keys" run_pty "$BIN" open --ttl 60s --all --no-keychain
check "agent holds 2 identities" bash -c "test \"\$(SSH_AUTH_SOCK='$HOME/.ssh-vault/agent.sock' ssh-add -l | wc -l)\" -eq 2"
"$BIN" close >/dev/null 2>&1
rm -f "$HOME/.ssh-vault/config.json"
check "--agent with no config loads both keys" run_pty "$BIN" open --ttl 60s --agent --no-keychain
check "agent holds 2 identities again" bash -c "test \"\$(SSH_AUTH_SOCK='$HOME/.ssh-vault/agent.sock' ssh-add -l | wc -l)\" -eq 2"
check "--all conflicts with --key" not "$BIN" open --all --key id_plain
"$BIN" close >/dev/null 2>&1

echo "== Keychain: passphrase asked once, then silent (cleans up its Keychain entry)"
check "first agent open (typed passphrase)" run_pty "$BIN" open --ttl 60s --key id_enc
"$BIN" close >/dev/null 2>&1
check "second agent open asks only for the vault password" /usr/bin/expect -f "$ROOT/tests/drive_vault_only.exp" "$BIN" open --ttl 60s --key id_enc
check "agent holds the encrypted key" bash -c "SSH_AUTH_SOCK='$HOME/.ssh-vault/agent.sock' ssh-add -l | grep -q test-enc"
SSH_AUTH_SOCK="$HOME/.ssh-vault/agent.sock" /usr/bin/ssh-add --apple-use-keychain -d "$HOME/.ssh/id_enc.pub" >/dev/null 2>&1
"$BIN" close >/dev/null 2>&1

echo
echo "passed $PASS, failed $FAIL"
[ "$FAIL" -eq 0 ]
