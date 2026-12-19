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
  find "$HOME" -type d -exec chmod u+rwx {} + 2>/dev/null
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
printf 'Finder metadata\n' > "$HOME/.ssh/.DS_Store"
ln -s /nonexistent/target "$HOME/.ssh/id_link"
cp "$HOME/.ssh/id_plain" "$HOME/id_rsa"
chmod 755 "$HOME/.ssh"

echo "== doctor (before)"
check "doctor flags loose permissions" bash -c "'$BIN' doctor | grep -q 'accessible by group/others'"
check "doctor exits non-zero on loose permissions" not "$BIN" doctor
"$BIN" doctor | grep -E 'UseKeychain|NO passphrase|plaintext|symlink' 
check "doctor flags UseKeychain" bash -c "'$BIN' doctor | grep -q UseKeychain"
check "doctor flags no-passphrase key" bash -c "'$BIN' doctor | grep -q 'NO passphrase'"
check "doctor flags plaintext copy" bash -c "'$BIN' doctor | grep -q 'plaintext key material'"

echo "== permission gate"
chmod 644 "$HOME/.ssh/id_plain"
check "doctor flags a loose private key" bash -c "'$BIN' doctor | grep -q 'id_plain has mode 0644'"
GATE_OUT=$("$BIN" migrate --dry-run 2>&1 </dev/null); GATE_RC=$?
check "migrate is blocked by loose permissions" test $GATE_RC -ne 0
check "block names the problem" bash -c 'printf "%s" "$1" | grep -q "will not run until"' _ "$GATE_OUT"
check "block shows the manual fix command" bash -c 'printf "%s" "$1" | grep -q "chmod go-rwx"' _ "$GATE_OUT"
check "status is blocked too" not bash -c "'$BIN' status </dev/null"
check "blocked run changed nothing" bash -c "test \"\$(stat -f %Lp '$HOME/.ssh/id_plain')\" = 644"
check "env is not blocked" bash -c "'$BIN' env </dev/null"
check "close is not blocked" bash -c "! '$BIN' close </dev/null 2>&1 | grep -q 'will not run until'"
E2E_FIX=n run_pty "$BIN" status >/dev/null 2>&1; DECLINE_RC=$?
check "declining the fix still blocks" test $DECLINE_RC -ne 0
check "declining leaves modes unchanged" bash -c "test \"\$(stat -f %Lp '$HOME/.ssh/id_plain')\" = 644 && test \"\$(stat -f %Lp '$HOME/.ssh')\" = 755"
run_pty "$BIN" status >/dev/null 2>&1; FIX_RC=$?
check "accepting the fix lets the command run" test $FIX_RC -eq 0
check "fix tightened the key" bash -c "test \"\$(stat -f %Lp '$HOME/.ssh/id_plain')\" = 600"
check "fix tightened ~/.ssh" bash -c "test \"\$(stat -f %Lp '$HOME/.ssh')\" = 700"
check "doctor reports compliant permissions" bash -c "'$BIN' doctor | grep -q 'Permissions on .* are compliant'"

echo "== migrate"
check "dry-run changes nothing" bash -c "'$BIN' migrate --dry-run && test ! -e '$HOME/.ssh-vault/vault.sparsebundle'"
MOUT=$(run_pty "$BIN" migrate --default-key id_plain 2>&1); MRC=$?
check "migrate succeeds" test $MRC -eq 0
[ $MRC -eq 0 ] || printf '%s\n' "$MOUT"
check "no deprecation warning from migrate" bash -c '! printf "%s" "$1" | grep -qi deprecated' _ "$MOUT"
check "original kept as backup" bash -c "ls -d '$HOME'/.ssh.pre-vault-* >/dev/null"
check "~/.ssh is empty when closed" bash -c "test -z \"\$(ls -A '$HOME/.ssh')\""
check "closed: no key visible" not test -e "$HOME/.ssh/id_plain"
check "closed: no socket" not test -e "$HOME/.ssh-vault/agent.sock"

echo "== open (mount only, the default)"
OOUT=$(run_pty "$BIN" open --ttl 60s 2>&1); ORC=$?
check "open succeeds" test $ORC -eq 0
[ $ORC -eq 0 ] || printf '%s\n' "$OOUT"
check "no deprecation warning from open" bash -c '! printf "%s" "$1" | grep -qi deprecated' _ "$OOUT"
check "password is not echoed by open" bash -c '! printf "%s" "$1" | grep -q "$2"' _ "$OOUT" "$PW"
check "vault mounted at ~/.ssh: key visible" test -f "$HOME/.ssh/id_plain"
check "mode preserved" bash -c "test \"\$(stat -f %Lp '$HOME/.ssh/id_plain')\" = 600"
check "no agent started" not test -e "$HOME/.ssh-vault/agent.sock"
check "status says Open, Mount only" bash -c "'$BIN' status | grep -q 'Open' && '$BIN' status | grep -q 'Mount only'"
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
check "close names what was holding it" bash -c 'printf "%s" "$1" | grep -q "In use by"' _ "$COUT"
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
check "agent socket and mounted vault pass the permission gate" bash -c "'$BIN' status </dev/null"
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

echo "== migrate-back"
run_pty "$BIN" open --ttl 60s >/dev/null 2>&1
ACTIVE_OUT=$("$BIN" migrate-back --yes 2>&1); ACTIVE_RC=$?
check "migrate-back refuses an active session" test $ACTIVE_RC -ne 0
check "active-session refusal explains close" bash -c 'printf "%s" "$1" | grep -q "vault session is active"' _ "$ACTIVE_OUT"
"$BIN" close >/dev/null 2>&1

NOTTY_OUT=$("$BIN" migrate-back --yes 2>&1); NOTTY_RC=$?
check "--yes still requires an interactive terminal" test $NOTTY_RC -ne 0
check "TTY refusal mentions the password prompt" bash -c 'printf "%s" "$1" | grep -q "interactive terminal"' _ "$NOTTY_OUT"

chmod 700 "$HOME/.ssh"
printf 'leave this alone\n' > "$HOME/.ssh/existing-file"
NONEMPTY_OUT=$("$BIN" migrate-back --yes 2>&1); NONEMPTY_RC=$?
check "migrate-back refuses a non-empty ~/.ssh" test $NONEMPTY_RC -ne 0
check "non-empty refusal will not merge" bash -c 'printf "%s" "$1" | grep -q "will not merge"' _ "$NONEMPTY_OUT"
rm "$HOME/.ssh/existing-file"
chmod 500 "$HOME/.ssh"

chmod 755 "$HOME/.ssh-vault"
GATE_BACK_OUT=$(E2E_FIX=n run_pty "$BIN" migrate-back --dry-run 2>&1); GATE_BACK_RC=$?
check "migrate-back is blocked by a loose ssh-vault directory" test $GATE_BACK_RC -ne 0
check "blocked migrate-back leaves the directory mode alone" bash -c "test \"\$(stat -f %Lp '$HOME/.ssh-vault')\" = 755"
chmod 700 "$HOME/.ssh-vault"
DRYOUT=$(run_pty "$BIN" migrate-back --dry-run 2>&1); DRYRC=$?
check "migrate-back dry-run succeeds" test $DRYRC -eq 0
check "dry-run keeps the vault" test -d "$HOME/.ssh-vault/vault.sparsebundle"
check "dry-run leaves ~/.ssh empty" bash -c "test -z \"\$(ls -A '$HOME/.ssh')\""
check "dry-run preserves ssh-vault directory mode" bash -c "test \"\$(stat -f %Lp '$HOME/.ssh-vault')\" = 700"

printf '{"keychain": false}' > "$HOME/.ssh-vault/config.json"
CANCELOUT=$(E2E_CONFIRM=no run_pty "$BIN" migrate-back 2>&1); CANCELRC=$?
check "typing no cancels migrate-back" test $CANCELRC -eq 0
check "cancel preserves the vault" test -d "$HOME/.ssh-vault/vault.sparsebundle"
check "cancel removes the plaintext staging copy" not test -e "$HOME/.ssh-migrate-back-staging"

BACKOUT=$(run_pty "$BIN" migrate-back --yes 2>&1); BACKRC=$?
check "migrate-back --yes succeeds" test $BACKRC -eq 0
check "--yes skips the final confirmation" bash -c '! printf "%s" "$1" | grep -q "permanently delete the encrypted vault"' _ "$BACKOUT"
check "restored private key" test -f "$HOME/.ssh/id_plain"
check "restored encrypted key" test -f "$HOME/.ssh/id_enc"
check "restored while-open file" bash -c "test \"\$(cat '$HOME/.ssh/newfile')\" = persisted-content"
check "restored nested file" bash -c "test \"\$(cat '$HOME/.ssh/subdir/n.txt')\" = nested"
check "restored updated config" bash -c "grep -q 'added while open' '$HOME/.ssh/config'"
check "restored known_hosts" test -f "$HOME/.ssh/known_hosts"
check "restored symlink" test -L "$HOME/.ssh/id_link"
check "restored file mode" bash -c "test \"\$(stat -f %Lp '$HOME/.ssh/id_plain')\" = 600"
check "restored directory mode" bash -c "test \"\$(stat -f %Lp '$HOME/.ssh')\" = 700"
check "restored updated file mode" bash -c "test \"\$(stat -f %Lp '$HOME/.ssh/newfile')\" = 640"
check "agent directory was skipped" not test -e "$HOME/.ssh/agent"
check "volume metadata was skipped" not test -e "$HOME/.ssh/.metadata_never_index"
check "Finder metadata was skipped" not test -e "$HOME/.ssh/.DS_Store"
check "original pre-vault backup remains" bash -c "ls -d '$HOME'/.ssh.pre-vault-* >/dev/null"
check "encrypted bundle removed" not test -e "$HOME/.ssh-vault/vault.sparsebundle"
check "session state removed" not test -e "$HOME/.ssh-vault/state.json"
check "agent socket removed" not test -e "$HOME/.ssh-vault/agent.sock"
check "ssh-vault config removed" not test -e "$HOME/.ssh-vault/config.json"
check "empty ssh-vault directory removed" not test -e "$HOME/.ssh-vault"
check "doctor recognizes normal SSH mode" bash -c "'$BIN' doctor | grep -q 'normal folder; keys are not vaulted'"

echo "== migrate-back with typed confirmation"
REMIGRATE_OUT=$(run_pty "$BIN" migrate --default-key id_plain 2>&1); REMIGRATE_RC=$?
check "re-migrate succeeds for confirmation test" test $REMIGRATE_RC -eq 0
printf 'leave this unrelated file alone\n' > "$HOME/.ssh-vault/keep-me"
TYPED_OUT=$(run_pty "$BIN" migrate-back 2>&1); TYPED_RC=$?
check "typed yes confirmation succeeds" test $TYPED_RC -eq 0
check "confirmation prompt is shown" bash -c 'printf "%s" "$1" | grep -q "Type '\''yes'\'' to restore"' _ "$TYPED_OUT"
check "typed confirmation removes the encrypted bundle" not test -e "$HOME/.ssh-vault/vault.sparsebundle"
check "typed confirmation restores SSH files" test -f "$HOME/.ssh/id_plain"
check "vault-owned config is removed" not test -e "$HOME/.ssh-vault/config.json"
check "non-empty ssh-vault directory is preserved" test -d "$HOME/.ssh-vault"
check "unrelated ssh-vault file is preserved" test -f "$HOME/.ssh-vault/keep-me"

echo
echo "passed $PASS, failed $FAIL"
[ "$FAIL" -eq 0 ]
