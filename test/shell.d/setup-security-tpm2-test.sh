#!/bin/bash

set -euo pipefail

source "$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)/base-test.sh"

SCRIPT="$ROOT/bin/omarchy-setup-security-tpm2"
HW_TPM2="$ROOT/bin/omarchy-hw-tpm2"

test_tmp=$(mktemp -d)
trap 'rm -rf "$test_tmp"' EXIT

# 1. omarchy-hw-tpm2 detects TPM 2.0 resource manager nodes without opening them.
hw_tmp="$test_tmp/hw"
mkdir -p "$hw_tmp/sys/class/tpmrm" "$hw_tmp/dev"
if OMARCHY_TPMRM_CLASS_PATH="$hw_tmp/sys/class/tpmrm" OMARCHY_DEV_PATH="$hw_tmp/dev" "$HW_TPM2"; then
  fail "omarchy-hw-tpm2 returns false when no tpmrm device exists"
fi
touch "$hw_tmp/sys/class/tpmrm/tpmrm0"
OMARCHY_TPMRM_CLASS_PATH="$hw_tmp/sys/class/tpmrm" OMARCHY_DEV_PATH="$hw_tmp/dev" "$HW_TPM2" ||
  fail "omarchy-hw-tpm2 returns true when sysfs tpmrm0 exists"
rm -f "$hw_tmp/sys/class/tpmrm/tpmrm0"
touch "$hw_tmp/dev/tpmrm0"
OMARCHY_TPMRM_CLASS_PATH="$hw_tmp/sys/class/tpmrm" OMARCHY_DEV_PATH="$hw_tmp/dev" "$HW_TPM2" ||
  fail "omarchy-hw-tpm2 returns true when /dev/tpmrm0 exists"
pass "omarchy-hw-tpm2 detects TPM 2.0 resource manager nodes accurately"

# 2. Setup wizard & privileged operations under OMARCHY_SECURITY_TPM2_TEST_ROOT.
FAKE_ROOT="$test_tmp/root"
STUBS="$test_tmp/stubs"
LOG_DIR="$test_tmp/logs"
LUKS_DIR="$test_tmp/luks"
TEST_RECOVERY_KEY="aaaaaaaa-bbbbbbbb-cccccccc-dddddddd-eeeeeeee-ffffffff-gggggggg-hhhhhhhh"
mkdir -p "$STUBS"

set_secure_boot() {
  local val=$1
  local efivar="$FAKE_ROOT/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c"
  mkdir -p "${efivar%/*}"
  if [[ -z $val ]]; then
    rm -f "$efivar"
  else
    printf '\x06\x00\x00\x00\x0'"$val" >"$efivar"
  fi
}

reset_fixture() {
  rm -rf "$FAKE_ROOT" "$LOG_DIR" "$LUKS_DIR"
  mkdir -p "$FAKE_ROOT/etc/mkinitcpio.conf.d" "$FAKE_ROOT/var/lib/omarchy" \
    "$FAKE_ROOT/run/lock" "$FAKE_ROOT/proc" "$FAKE_ROOT/sys/class/tpmrm" \
    "$FAKE_ROOT/dev" "$FAKE_ROOT/sys/firmware/efi/efivars" \
    "$LOG_DIR" "$LUKS_DIR/slots" "$LUKS_DIR/tokens"
  touch "$FAKE_ROOT/sys/class/tpmrm/tpmrm0" "$FAKE_ROOT/dev/tpmrm0"
  printf 'my-disk-passphrase' >"$LUKS_DIR/slots/0"
  printf '2\n' >"$LUKS_DIR/version"
  printf 'cryptdevice=UUID=11111111-2222-3333-4444-555555555555:root root=/dev/mapper/root\n' >"$FAKE_ROOT/proc/cmdline"
  set_secure_boot 1
  : >"$LOG_DIR/rebuild.log"
  : >"$LOG_DIR/cmdline.log"
  : >"$LOG_DIR/enroll.log"
  : >"$LOG_DIR/gum-choose.log"
  rm -f "$LOG_DIR/confirm-idx" "$LOG_DIR/input-idx" "$LOG_DIR/luks-dump-count"
}

cat >"$STUBS/sudo" <<'STUB'
#!/bin/bash
if [[ ${1:-} == "-v" ]]; then
  exit 0
fi
exec "$@"
STUB

cat >"$STUBS/findmnt" <<'STUB'
#!/bin/bash
echo "${TEST_ROOT_SOURCE:-/dev/mapper/root}[/@]"
STUB

cat >"$STUBS/lsblk" <<'STUB'
#!/bin/bash
if [[ $1 == "-dno" && $2 == "UUID" ]]; then
  echo "11111111-2222-3333-4444-555555555555"
  exit 0
fi
if [[ ${TEST_UNENCRYPTED:-0} == "1" ]]; then
  printf '/dev/nvme0n1p2 part btrfs\n'
else
  printf '/dev/mapper/root crypt btrfs\n/dev/nvme0n1p2 part crypto_LUKS\n'
fi
STUB

cat >"$STUBS/readlink" <<'STUB'
#!/bin/bash
if [[ $1 == "-f" && $2 == /dev/* ]]; then
  printf '%s\n' "$2"
  exit 0
fi
exec /usr/bin/readlink "$@"
STUB

cat >"$STUBS/cryptsetup" <<'STUB'
#!/bin/bash
set -euo pipefail
action=$1
shift
case "$action" in
  luksDump)
    if [[ ${1:-} == "--dump-json-metadata" ]]; then
      [[ $(cat "$LUKS_DIR/version") == "2" ]] || exit 1
      [[ ${TEST_LUKS_DUMP_FAIL:-0} == "1" ]] && exit 1
      if [[ -n ${TEST_LUKS_DUMP_FAIL_AFTER:-} ]]; then
        count_file="$LOG_DIR/luks-dump-count"
        n=0
        [[ -f $count_file ]] && n=$(<"$count_file")
        n=$((n + 1))
        echo "$n" >"$count_file"
        (( n > TEST_LUKS_DUMP_FAIL_AFTER )) && exit 1
      fi
      echo '{'
      echo '  "keyslots":{'
      first=1
      for f in "$LUKS_DIR/slots"/*; do
        [[ -f $f ]] || continue
        (( first )) || echo ','
        first=0
        printf '    "%s":{"type":"luks2"}' "$(basename "$f")"
      done
      echo ''
      echo '  },'
      echo '  "tokens":{'
      first=1
      for f in "$LUKS_DIR/tokens"/*; do
        [[ -f $f ]] || continue
        (( first )) || echo ','
        first=0
        cat "$f"
      done
      echo ''
      echo '  }'
      echo '}'
      exit 0
    fi
    ver=$(cat "$LUKS_DIR/version")
    echo "LUKS header information"
    echo "Version:       	$ver"
    echo "Keyslots:"
    for f in "$LUKS_DIR/slots"/*; do
      [[ -f $f ]] || continue
      echo "  $(basename "$f"): luks2"
    done
    ;;
  open)
    token_only=0
    token_id=""
    token_type=""
    key_slot=""
    for arg in "$@"; do
      case "$arg" in
        --token-only) token_only=1 ;;
        --token-id=*) token_id=${arg#--token-id=} ;;
        --token-type=*) token_type=${arg#--token-type=} ;;
        --key-slot=*) key_slot=${arg#--key-slot=} ;;
      esac
    done
    # Also support two-argument `--token-type passphrase-only` / `--key-slot <n>`
    prev=""
    for arg in "$@"; do
      if [[ $prev == "--token-type" ]]; then
        token_type=$arg
      elif [[ $prev == "--token-id" ]]; then
        token_id=$arg
      elif [[ $prev == "--key-slot" ]]; then
        key_slot=$arg
      fi
      prev=$arg
    done
    entered=$(cat)
    if (( token_only )) && [[ -n $token_id ]]; then
      [[ ${TEST_TPM2_VERIFY_FAIL:-0} == "1" ]] && exit 2
      tf="$LUKS_DIR/tokens/$token_id"
      [[ -f $tf ]] || exit 2
      slot=$(jq -r '.keyslots[0] // ""' <<<"$(sed 's/^ *"[0-9]*"://' "$tf")" 2>/dev/null || true)
      [[ -n ${TEST_TPM2_VERIFY_FAIL_SLOT:-} && $slot == "$TEST_TPM2_VERIFY_FAIL_SLOT" ]] && exit 2
      [[ -n $slot && -f $LUKS_DIR/slots/$slot ]] || exit 2
      if [[ $(<"$LUKS_DIR/slots/$slot") == "tpm2-sealed-$entered" ]]; then
        echo "Key slot $slot unlocked."
        exit 0
      fi
      exit 2
    fi
    if [[ $token_type == "passphrase-only" ]]; then
      [[ ${TEST_PASSPHRASE_VERIFY_FAIL:-0} == "1" ]] && exit 2
      for f in "$LUKS_DIR/slots"/*; do
        [[ -f $f ]] || continue
        s=$(basename "$f")
        [[ -n $key_slot && $s != "$key_slot" ]] && continue
        val=$(<"$f")
        [[ $val == tpm2-sealed-* ]] && continue
        if [[ $entered == "$val" ]]; then
          echo "Key slot $s unlocked."
          exit 0
        fi
      done
      exit 2
    fi
    for f in "$LUKS_DIR/slots"/*; do
      [[ -f $f ]] || continue
      if [[ $entered == "$(<"$f")" ]]; then
        echo "Key slot $(basename "$f") unlocked."
        exit 0
      fi
    done
    exit 2
    ;;
  token)
    sub=$1
    shift
    case "$sub" in
      import)
        payload=$(cat)
        tok=0
        while [[ -e $LUKS_DIR/tokens/$tok ]]; do
          tok=$((tok + 1))
        done
        printf '    "%s":%s\n' "$tok" "$payload" >"$LUKS_DIR/tokens/$tok"
        exit 0
        ;;
      remove)
        tid=""
        while (($#)); do
          if [[ $1 == "--token-id" ]]; then
            tid=$2
            shift 2
          else
            shift
          fi
        done
        [[ -n $tid ]] && rm -f "$LUKS_DIR/tokens/$tid"
        exit 0
        ;;
    esac
    exit 1
    ;;
  *)
    exit 1
    ;;
esac
STUB

cat >"$STUBS/systemd-cryptenroll" <<'STUB'
#!/bin/bash
set -euo pipefail
if [[ ${1:-} == "--help" ]]; then
  if [[ ${TEST_OLD_SYSTEMD:-0} == "1" ]]; then
    echo "     --tpm2-with-pin=BOOL                    Whether to require entering a PIN"
  else
    echo "     --tpm2-with-pin=BOOL|direct             Whether to require entering a PIN"
  fi
  exit 0
fi

echo "$*" >>"$LOG_DIR/enroll.log"

wipe=""
pcrs=""
enroll_tpm2=0
enroll_recovery=0
enroll_password=0
unlock_tpm2=0
for arg in "$@"; do
  case "$arg" in
    --wipe-slot=*) wipe=${arg#--wipe-slot=} ;;
    --tpm2-pcrs=*) pcrs=${arg#--tpm2-pcrs=} ;;
    --tpm2-device=*) enroll_tpm2=1 ;;
    --recovery-key) enroll_recovery=1 ;;
    --password) enroll_password=1 ;;
    --unlock-tpm2-device=*) unlock_tpm2=1 ;;
  esac
done

verify_unlock() {
  [[ -n ${CREDENTIALS_DIRECTORY:-} ]] || { echo "missing CREDENTIALS_DIRECTORY" >&2; exit 1; }
  if (( unlock_tpm2 )); then
    [[ ${TEST_TPM2_UNLOCK_FAIL:-0} == "1" ]] && { echo "tpm2 unlock failed" >&2; exit 1; }
    local pin
    pin=$(<"$CREDENTIALS_DIRECTORY/cryptenroll.tpm2-pin")
    for f in "$LUKS_DIR/slots"/*; do
      [[ -f $f ]] || continue
      if [[ $(<"$f") == "tpm2-sealed-$pin" ]]; then
        return 0
      fi
    done
    echo "wrong tpm2 pin" >&2
    exit 1
  else
    local pass
    pass=$(<"$CREDENTIALS_DIRECTORY/cryptenroll.passphrase")
    for f in "$LUKS_DIR/slots"/*; do
      [[ -f $f ]] || continue
      if [[ $(<"$f") == "$pass" ]]; then
        return 0
      fi
    done
    echo "wrong passphrase" >&2
    exit 1
  fi
}

next_free_slot() {
  local s=0
  while [[ -e $LUKS_DIR/slots/$s ]]; do
    s=$((s + 1))
  done
  echo "$s"
}

next_free_tok() {
  local t=0
  while [[ -e $LUKS_DIR/tokens/$t ]]; do
    t=$((t + 1))
  done
  echo "$t"
}

if (( enroll_recovery )); then
  verify_unlock
  s=$(next_free_slot)
  t=$(next_free_tok)
  rk="${TEST_RECOVERY_KEY:-aaaaaaaa-bbbbbbbb-cccccccc-dddddddd-eeeeeeee-ffffffff-gggggggg-hhhhhhhh}"
  printf '%s' "$rk" >"$LUKS_DIR/slots/$s"
  cat >"$LUKS_DIR/tokens/$t" <<EOF
    "$t":{
      "type":"systemd-recovery",
      "keyslots":["$s"]
    }
EOF
  printf '    %s\n' "$rk"
  echo "New recovery key enrolled as key slot $s." >&2
  exit 0
fi

if (( enroll_tpm2 )); then
  verify_unlock
  pin=$(<"$CREDENTIALS_DIRECTORY/cryptenroll.new-tpm2-pin")
  printf '%s' "$pin" >"$LOG_DIR/last-new-pin"
  s=$(next_free_slot)
  t=$(next_free_tok)
  printf 'tpm2-sealed-%s' "$pin" >"$LUKS_DIR/slots/$s"
  pcr_json=""
  if [[ -n $pcrs ]]; then
    pcr_json=${pcrs//+/,}
  fi
  cat >"$LUKS_DIR/tokens/$t" <<EOF
    "$t":{
      "type":"systemd-tpm2",
      "keyslots":[
        "$s"
      ],
      "tpm2-pcrs":[$pcr_json],
      "tpm2-pin":true
    }
EOF
  echo "New TPM2 token enrolled as key slot $s."
  exit 0
fi

if (( enroll_password )); then
  verify_unlock
  new_pw=$(<"$CREDENTIALS_DIRECTORY/cryptenroll.new-passphrase")
  s=$(next_free_slot)
  printf '%s' "$new_pw" >"$LUKS_DIR/slots/$s"
  echo "New password enrolled as key slot $s."
  exit 0
fi

if [[ $wipe =~ ^[0-9]+$ ]]; then
  rm -f "$LUKS_DIR/slots/$wipe"
  for tf in "$LUKS_DIR/tokens"/*; do
    [[ -f $tf ]] || continue
    tok_json=$(sed 's/^ *"[0-9]*"://' "$tf")
    if jq -e --arg s "$wipe" '(.keyslots // []) | index($s) != null' <<<"$tok_json" >/dev/null 2>&1; then
      if jq -e '.type == "omarchy-tpm2"' <<<"$tok_json" >/dev/null 2>&1; then
        tid=$(basename "$tf")
        printf '    "%s":{"type":"omarchy-tpm2","keyslots":[]}\n' "$tid" >"$tf"
      else
        rm -f "$tf"
      fi
    fi
  done
  exit 0
fi

exit 1
STUB

cat >"$STUBS/omarchy-boot-backend" <<'STUB'
#!/bin/bash
printf '%s\n' "${TEST_BOOT_BACKEND:-systemd-boot}"
STUB

cat >"$STUBS/omarchy-boot-rebuild" <<'STUB'
#!/bin/bash
echo "rebuild" >>"$LOG_DIR/rebuild.log"
[[ ${TEST_REBUILD_FAIL:-0} == "1" ]] && exit 1
exit 0
STUB

cat >"$STUBS/omarchy-boot-cmdline" <<'STUB'
#!/bin/bash
action=$1
group=$2
shift 2
case "$action" in
  get)
    [[ -f "$LOG_DIR/cmdline.$group" ]] && cat "$LOG_DIR/cmdline.$group"
    ;;
  set)
    echo "set $group $*" >>"$LOG_DIR/cmdline.log"
    printf '%s\n' "$*" >"$LOG_DIR/cmdline.$group"
    ;;
  unset)
    echo "unset $group" >>"$LOG_DIR/cmdline.log"
    rm -f "$LOG_DIR/cmdline.$group"
    ;;
esac
exit 0
STUB

cat >"$STUBS/gum" <<'STUB'
#!/bin/bash
sub=$1
shift
case "$sub" in
  choose)
    while (($#)); do
      if [[ $1 == "--header" ]]; then
        shift 2
      else
        printf '%s\n' "$1" >>"$LOG_DIR/gum-choose.log"
        shift
      fi
    done
    printf '%s\n' "${TEST_GUM_CHOICE:-Cancel}"
    ;;
  confirm)
    if [[ -n ${TEST_GUM_CONFIRM_SEQ:-} ]]; then
      idx=0
      [[ -f "$LOG_DIR/confirm-idx" ]] && idx=$(<"$LOG_DIR/confirm-idx")
      echo "$((idx + 1))" >"$LOG_DIR/confirm-idx"
      IFS=',' read -ra _seq <<<"$TEST_GUM_CONFIRM_SEQ"
      exit "${_seq[$idx]:-0}"
    fi
    exit "${TEST_GUM_CONFIRM:-0}"
    ;;
  input)
    if [[ -n ${TEST_INPUT_SEQ:-} ]]; then
      idx=0
      [[ -f "$LOG_DIR/input-idx" ]] && idx=$(<"$LOG_DIR/input-idx")
      echo "$((idx + 1))" >"$LOG_DIR/input-idx"
      IFS=',' read -ra _seq <<<"$TEST_INPUT_SEQ"
      printf '%s\n' "${_seq[$idx]:-my-disk-passphrase}"
    else
      printf '%s\n' "${TEST_PASSPHRASE:-my-disk-passphrase}"
    fi
    ;;
  spin)
    while (($#)); do
      if [[ $1 == "--" ]]; then
        shift
        break
      fi
      shift
    done
    "$@"
    ;;
esac
STUB

chmod +x "$STUBS"/*

run_cmd() {
  env \
    PATH="$STUBS:$PATH" \
    OMARCHY_SECURITY_TPM2_TEST_ROOT="$FAKE_ROOT" \
    LUKS_DIR="$LUKS_DIR" \
    LOG_DIR="$LOG_DIR" \
    TEST_RECOVERY_KEY="$TEST_RECOVERY_KEY" \
    "$SCRIPT" "$@"
}

# 2a. Enable with Secure Boot ON generates 256-bit recovery key, enrolls TPM2+PIN
# with PCR 7 + --tpm2-with-pin=direct, live-verifies it, displays recovery key,
# rebuilds boot images, and removes Keyslot 0 after user confirms recovery key saved.
reset_fixture
out=$(run_cmd)
run_cmd --active || fail "enroll activates TPM2 state"
[[ $out == *"$TEST_RECOVERY_KEY"* ]] || fail "displays generated 256-bit recovery key once" "$out"
grep -q -- '--tpm2-pcrs=7' "$LOG_DIR/enroll.log" || fail "Secure Boot ON binds PCR 7" "$(<"$LOG_DIR/enroll.log")"
grep -q -- '--tpm2-with-pin=direct' "$LOG_DIR/enroll.log" || fail "systemd 262+ uses --tpm2-with-pin=direct" "$(<"$LOG_DIR/enroll.log")"
if grep -q 'my-disk-passphrase' "$LOG_DIR/enroll.log"; then
  fail "passphrase must never appear in systemd-cryptenroll argv" "$(<"$LOG_DIR/enroll.log")"
fi
[[ ! -e $LUKS_DIR/slots/0 && -f $LUKS_DIR/slots/1 && -f $LUKS_DIR/slots/2 ]] ||
  fail "removes Keyslot 0 after confirmation, keeping 256-bit recovery slot 1 and TPM2 slot 2"
[[ -f $FAKE_ROOT/etc/mkinitcpio.conf.d/99-omarchy-security-tpm2.conf ]] ||
  fail "writes mkinitcpio drop-in for encrypt hook"
grep -q '^PCRS=7$' "$FAKE_ROOT/var/lib/omarchy/tpm2" || fail "state records PCR 7"
[[ ! -e $FAKE_ROOT/var/lib/omarchy/tpm2.pending ]] || fail "clears pending journal after marking"
(( $(wc -l <"$LOG_DIR/rebuild.log") == 1 )) || fail "enroll rebuilds boot images once"
pass "Secure Boot ON enrolls recovery key + TPM2+PIN (PCR 7), live-verifies, and removes Keyslot 0"

# 2b. Declining recovery key confirmation rolls back TPM2 + newly created recovery
# key and leaves Keyslot 0 intact.
reset_fixture
TEST_GUM_CONFIRM_SEQ="0,1" run_cmd >/dev/null
if run_cmd --active; then fail "declining recovery key confirmation rolls back active state"; fi
[[ -f $LUKS_DIR/slots/0 && ! -e $LUKS_DIR/slots/1 && ! -e $LUKS_DIR/slots/2 ]] ||
  fail "declining recovery key confirmation keeps Keyslot 0 and wipes new recovery + TPM2 slots"
pass "declining recovery key confirmation rolls back cleanly and keeps Keyslot 0 intact"

# 2b2. Pre-existing recovery key (e.g. from an earlier interrupted setup) must be
# verified before removing Keyslot 0; wrong key rolls back and keeps Keyslot 0.
reset_fixture
printf '%s' "$TEST_RECOVERY_KEY" >"$LUKS_DIR/slots/1"
cat >"$LUKS_DIR/tokens/0" <<'EOF'
    "0":{
      "type":"systemd-recovery",
      "keyslots":["1"]
    }
EOF
if TEST_INPUT_SEQ="my-disk-passphrase,wrong-recovery-key" run_cmd >/dev/null 2>&1; then
  fail "initial enable with pre-existing recovery key rejects wrong recovery key"
fi
[[ -f $LUKS_DIR/slots/0 && -f $LUKS_DIR/slots/1 && ! -e $LUKS_DIR/slots/2 ]] ||
  fail "wrong pre-existing recovery key rolls back TPM2 and keeps Keyslot 0 and recovery slot"
rm -f "$LOG_DIR/input-idx"
TEST_INPUT_SEQ="my-disk-passphrase,$TEST_RECOVERY_KEY" run_cmd >/dev/null
run_cmd --active || fail "verified pre-existing recovery key completes enable"
[[ ! -e $LUKS_DIR/slots/0 && -f $LUKS_DIR/slots/1 && -f $LUKS_DIR/slots/2 ]] ||
  fail "verified pre-existing recovery key removes Keyslot 0 and keeps recovery + TPM2 slots"
pass "pre-existing recovery key requires verification before removing Keyslot 0"

# 2c. Live TPM2 verification failure rolls back everything and preserves Keyslot 0.
reset_fixture
if TEST_TPM2_VERIFY_FAIL=1 run_cmd >/dev/null 2>&1; then
  fail "fails when newly enrolled TPM2 slot fails live unlock verification"
fi
[[ -f $LUKS_DIR/slots/0 && ! -e $LUKS_DIR/slots/1 && ! -e $LUKS_DIR/slots/2 ]] ||
  fail "live verification failure rolls back recovery + TPM2 slots and keeps Keyslot 0"
[[ ! -e $FAKE_ROOT/var/lib/omarchy/tpm2 && ! -e $FAKE_ROOT/etc/mkinitcpio.conf.d/99-omarchy-security-tpm2.conf ]] ||
  fail "live verification failure leaves no state or drop-in"
pass "live TPM2 unlock verification failure rolls back cleanly without touching Keyslot 0"

# 2d. Enrollment with Secure Boot OFF binds empty PCRs, and older systemd uses yes.
reset_fixture
set_secure_boot 0
out=$(TEST_OLD_SYSTEMD=1 run_cmd)
[[ $out == *"Secure Boot is off"* && $out == *"Setup > Security > Secure Boot"* ]] ||
  fail "Secure Boot OFF explains PCR 7 omission" "$out"
grep -q -- '--tpm2-pcrs= ' "$LOG_DIR/enroll.log" || fail "Secure Boot OFF passes empty --tpm2-pcrs=" "$(<"$LOG_DIR/enroll.log")"
grep -q -- '--tpm2-with-pin=yes' "$LOG_DIR/enroll.log" || fail "older systemd uses --tpm2-with-pin=yes" "$(<"$LOG_DIR/enroll.log")"
grep -q '^PCRS=$' "$FAKE_ROOT/var/lib/omarchy/tpm2" || fail "state records empty PCR policy"
pass "Secure Boot OFF enrolls empty PCR policy and older systemd uses --tpm2-with-pin=yes"

# 2e. Re-enroll via recovery key (e.g., after BIOS update broke PCR 7) keeps existing
# recovery key intact, updates PCR 7, and wipes only old Omarchy TPM2 slot (preserving
# unrelated user TPM2 slots 5 and 6).
printf 'user-tpm2-slot\n' >"$LUKS_DIR/slots/5"
cat >"$LUKS_DIR/tokens/5" <<'EOF'
    "5":{
      "type":"systemd-tpm2",
      "keyslots":["5"],
      "tpm2-pcrs":[0,7],
      "tpm2-pin":false
    }
EOF
printf 'user-tpm2-pin-slot\n' >"$LUKS_DIR/slots/6"
cat >"$LUKS_DIR/tokens/6" <<'EOF'
    "6":{
      "type":"systemd-tpm2",
      "keyslots":["6"],
      "tpm2-pcrs":[7],
      "tpm2-pin":true
    }
EOF
set_secure_boot 1
# Simulate BIOS update: old TPM2 slot 2 fails __verify, so flow prompts for recovery key,
# enrolls new TPM2 slot with updated PCR 7, live-verifies new slot, and retires slot 2.
TEST_GUM_CHOICE="Re-enroll TPM2 (update PCR policy)" \
  TEST_INPUT_SEQ="my-disk-passphrase,$TEST_RECOVERY_KEY" \
  TEST_TPM2_VERIFY_FAIL_SLOT=2 \
  run_cmd >/dev/null
# Verify recovery key was preserved (slot 1), new TPM2 slot created (slot 0 reused), old slot 2 wiped, user slots 5 & 6 preserved.
grep -q '^PCRS=7$' "$FAKE_ROOT/var/lib/omarchy/tpm2" || fail "re-enroll updates PCR policy to 7"
[[ -f $LUKS_DIR/slots/1 && ! -e $LUKS_DIR/slots/2 && -f $LUKS_DIR/slots/5 && -f $LUKS_DIR/slots/6 ]] ||
  fail "re-enroll preserves recovery key and unrelated user TPM2 slots while retiring old Omarchy slot"
pass "re-enroll updates PCR policy via recovery key while preserving recovery key and user TPM2 slots"

# 2f. Password change on TPM2-only root (__verify + __rekey) rotates TPM2 PIN
# without disturbing recovery key or rebuilding boot images, and preserves live
# PCR 7 from the LUKS2 header even if the state file was rolled back to PCRS=.
rebuilds_before=$(wc -l <"$LOG_DIR/rebuild.log")
sed -i 's/^PCRS=7$/PCRS=/' "$FAKE_ROOT/var/lib/omarchy/tpm2"
printf 'my-disk-passphrase\0' | run_cmd __verify || fail "__verify accepts valid TPM2 passphrase"
if printf 'wrong-passphrase\0' | run_cmd __verify; then
  fail "__verify rejects wrong TPM2 passphrase"
fi
printf 'my-disk-passphrase\0rotated-passphrase\0' | run_cmd __rekey || fail "__rekey rotates TPM2 passphrase"
grep -q '^PCRS=7$' "$FAKE_ROOT/var/lib/omarchy/tpm2" || fail "__rekey preserves live PCR 7 from LUKS2 header over stale state file"
printf 'rotated-passphrase\0' | run_cmd __verify || fail "__verify accepts rotated TPM2 passphrase"
if printf 'my-disk-passphrase\0' | run_cmd __verify; then
  fail "__verify rejects old passphrase after __rekey"
fi
(( $(wc -l <"$LOG_DIR/rebuild.log") == rebuilds_before )) || fail "__rekey does not rebuild boot images"
pass "__verify and __rekey rotate TPM2-only root passphrase while preserving live PCR 7"

# 2g. Turning TPM2 OFF restores a verified standard Argon2id passphrase slot
# BEFORE wiping Omarchy's TPM2 slot, preserving recovery key and user slots 5 & 6.
if TEST_PASSPHRASE_VERIFY_FAIL=1 TEST_PASSPHRASE="rotated-passphrase" run_cmd --off >/dev/null 2>&1; then
  fail "--off refuses to wipe TPM2 slot when restored passphrase verification fails"
fi
run_cmd --active || fail "failed passphrase restore keeps TPM2 active"
TEST_PASSPHRASE="rotated-passphrase" run_cmd --off >/dev/null
if run_cmd --active; then fail "--off clears active state"; fi
[[ -f $LUKS_DIR/slots/1 && -f $LUKS_DIR/slots/5 && -f $LUKS_DIR/slots/6 ]] ||
  fail "--off preserves recovery key and unrelated user slots 5 & 6"
[[ ! -e $FAKE_ROOT/etc/mkinitcpio.conf.d/99-omarchy-security-tpm2.conf && ! -e $FAKE_ROOT/var/lib/omarchy/tpm2 ]] ||
  fail "--off deletes drop-in and state file"
# Verify restored passphrase slot actually unlocks passphrase-only!
printf 'rotated-passphrase' | PATH="$STUBS:$PATH" LUKS_DIR="$LUKS_DIR" LOG_DIR="$LOG_DIR" \
  cryptsetup open --test-passphrase --token-type passphrase-only --key-file=- /dev/nvme0n1p2 >/dev/null ||
  fail "--off restored a working standard passphrase slot"
pass "--off restores and verifies standard passphrase slot before wiping TPM2 slot"

# 2h. sd-encrypt rd.luks.options precedence (UUID > crypttab > global) AND last-wins
# for repeated options at the same level.
reset_fixture
printf 'rd.luks.name=11111111-2222-3333-4444-555555555555=root rd.luks.options=discard rd.luks.options=tries=3 root=/dev/mapper/root\n' >"$FAKE_ROOT/proc/cmdline"
run_cmd >/dev/null
grep -qx 'set omarchy-security-tpm2 rd.luks.options=11111111-2222-3333-4444-555555555555=tries=3,tpm2-device=auto' "$LOG_DIR/cmdline.log" ||
  fail "repeated global rd.luks.options uses last-wins (does not resurrect discard)" "$(<"$LOG_DIR/cmdline.log")"

reset_fixture
printf 'rd.luks.name=11111111-2222-3333-4444-555555555555=root rd.luks.options=discard rd.luks.options=11111111-2222-3333-4444-555555555555=discard,tries=5 rd.luks.options=11111111-2222-3333-4444-555555555555=tries=3 root=/dev/mapper/root\n' >"$FAKE_ROOT/proc/cmdline"
run_cmd >/dev/null
grep -qx 'set omarchy-security-tpm2 rd.luks.options=11111111-2222-3333-4444-555555555555=tries=3,tpm2-device=auto' "$LOG_DIR/cmdline.log" ||
  fail "repeated UUID rd.luks.options uses last-wins over global and earlier UUID options" "$(<"$LOG_DIR/cmdline.log")"
pass "sd-encrypt rd.luks.options preserves systemd precedence and last-wins semantics"

# 2i. Prerequisites, crash-journal recovery, LUKS1 __rotate safety, and deterministic lock test.
reset_fixture
rm -f "$FAKE_ROOT/sys/class/tpmrm/tpmrm0" "$FAKE_ROOT/dev/tpmrm0"
if run_cmd >/dev/null 2>&1; then fail "rejects machine without TPM2"; fi

reset_fixture
if TEST_UNENCRYPTED=1 run_cmd >/dev/null 2>&1; then fail "rejects unencrypted root"; fi

reset_fixture
printf '1\n' >"$LUKS_DIR/version"
if run_cmd >/dev/null 2>&1; then fail "rejects LUKS1 root"; fi
# LUKS1 root password change calling __rotate must succeed cleanly without failing on LUKS2 JSON.
printf 'new-luks1-pass\0' | run_cmd __rotate || fail "__rotate skips LUKS1 roots cleanly"

reset_fixture
touch "$FAKE_ROOT/var/lib/omarchy/passwordless-login" "$FAKE_ROOT/etc/mkinitcpio.conf.d/99-omarchy-passwordless-login.conf"
if run_cmd >/dev/null 2>&1; then fail "refuses enrollment when passwordless login is active"; fi

reset_fixture
printf 'HOOKS=(base udev plymouth block encrypt filesystems)\n' >"$FAKE_ROOT/etc/mkinitcpio.conf"
if run_cmd >/dev/null 2>&1; then fail "rejects legacy plymouth encrypt setup"; fi

reset_fixture
if TEST_BOOT_BACKEND=none run_cmd >/dev/null 2>&1; then fail "rejects unmanaged boot loader"; fi
[[ -f $LUKS_DIR/slots/0 && ! -e $LUKS_DIR/slots/1 && ! -e $LUKS_DIR/slots/2 ]] ||
  fail "unmanaged boot loader refusal leaves Keyslot 0 untouched"

# Interrupted TPM2 password change (both old marked slot 2 and new unmarked
# pending slot 3 exist): __settle verifies the kept password, marks slot 3,
# retires old slot 2, clears tpm2.pending, and preserves recovery + user slots.
reset_fixture
printf '%s' "$TEST_RECOVERY_KEY" >"$LUKS_DIR/slots/1"
cat >"$LUKS_DIR/tokens/0" <<'EOF'
    "0":{
      "type":"systemd-recovery",
      "keyslots":["1"]
    }
EOF
rm -f "$LUKS_DIR/slots/0"
printf 'tpm2-sealed-old-pin' >"$LUKS_DIR/slots/2"
cat >"$LUKS_DIR/tokens/1" <<'EOF'
    "1":{
      "type":"systemd-tpm2",
      "keyslots":["2"],
      "tpm2-pcrs":[7],
      "tpm2-pin":true
    }
EOF
cat >"$LUKS_DIR/tokens/2" <<'EOF'
    "2":{
      "type":"omarchy-tpm2",
      "keyslots":["2"]
    }
EOF
printf 'tpm2-sealed-new-pin' >"$LUKS_DIR/slots/3"
cat >"$LUKS_DIR/tokens/3" <<'EOF'
    "3":{
      "type":"systemd-tpm2",
      "keyslots":["3"],
      "tpm2-pcrs":[7],
      "tpm2-pin":true
    }
EOF
printf 'user-pin' >"$LUKS_DIR/slots/6"
cat >"$LUKS_DIR/tokens/4" <<'EOF'
    "4":{
      "type":"systemd-tpm2",
      "keyslots":["6"],
      "tpm2-pcrs":[7],
      "tpm2-pin":true
    }
EOF
cat >"$FAKE_ROOT/var/lib/omarchy/tpm2.pending" <<'EOF'
DEVICE_UUID=11111111-2222-3333-4444-555555555555
PRE_PIN_SLOTS=2 6
EOF
printf 'new-pin\0' | run_cmd __settle || fail "__settle completes interrupted TPM2 rekey"
[[ ! -e $LUKS_DIR/slots/2 && -f $LUKS_DIR/slots/3 && -f $LUKS_DIR/slots/1 && -f $LUKS_DIR/slots/6 ]] ||
  fail "__settle retires old slot 2, keeps new slot 3, and preserves recovery + user slots"
[[ ! -e $FAKE_ROOT/var/lib/omarchy/tpm2.pending ]] || fail "__settle clears tpm2.pending"
printf 'new-pin\0' | run_cmd __verify || fail "__settle marks kept slot 3 so __verify accepts new-pin"
if printf 'old-pin\0' | run_cmd __verify; then
  fail "old-pin must no longer unlock after __settle"
fi

# Interrupted enrollment (power cut after systemd-cryptenroll, before omarchy-tpm2 marker):
# tpm2.pending lets __rotate clean up the unmarked slot while preserving user slot 6.
reset_fixture
printf 'user-pin\n' >"$LUKS_DIR/slots/6"
cat >"$LUKS_DIR/tokens/6" <<'EOF'
    "6":{
      "type":"systemd-tpm2",
      "keyslots":["6"],
      "tpm2-pcrs":[7],
      "tpm2-pin":true
    }
EOF
printf 'tpm2-sealed-old\n' >"$LUKS_DIR/slots/2"
cat >"$LUKS_DIR/tokens/2" <<'EOF'
    "2":{
      "type":"systemd-tpm2",
      "keyslots":["2"],
      "tpm2-pcrs":[7],
      "tpm2-pin":true
    }
EOF
cat >"$FAKE_ROOT/var/lib/omarchy/tpm2.pending" <<'EOF'
DEVICE_UUID=11111111-2222-3333-4444-555555555555
PRE_PIN_SLOTS=6
EOF
printf 'new-pass\0' | run_cmd __rotate >/dev/null 2>&1
[[ -f $LUKS_DIR/slots/0 && ! -e $LUKS_DIR/slots/2 && -f $LUKS_DIR/slots/6 && ! -e $FAKE_ROOT/var/lib/omarchy/tpm2.pending ]] ||
  fail "__rotate cleans up interrupted unmarked enrollment via tpm2.pending while preserving user slot 6"

# Ambiguous tpm2.pending (>1 unmarked PIN slot beyond PRE_PIN_SLOTS) fails closed
# without wiping either slot.
reset_fixture
printf 'tpm2-sealed-a\n' >"$LUKS_DIR/slots/2"
cat >"$LUKS_DIR/tokens/2" <<'EOF'
    "2":{
      "type":"systemd-tpm2",
      "keyslots":["2"],
      "tpm2-pcrs":[7],
      "tpm2-pin":true
    }
EOF
printf 'tpm2-sealed-b\n' >"$LUKS_DIR/slots/3"
cat >"$LUKS_DIR/tokens/3" <<'EOF'
    "3":{
      "type":"systemd-tpm2",
      "keyslots":["3"],
      "tpm2-pcrs":[7],
      "tpm2-pin":true
    }
EOF
cat >"$FAKE_ROOT/var/lib/omarchy/tpm2.pending" <<'EOF'
DEVICE_UUID=11111111-2222-3333-4444-555555555555
PRE_PIN_SLOTS=
EOF
if printf 'new-pass\0' | run_cmd __rotate >/dev/null 2>&1; then
  fail "__rotate fails closed when tpm2.pending sees >1 unmarked PIN slots"
fi
[[ -f $LUKS_DIR/slots/2 && -f $LUKS_DIR/slots/3 ]] ||
  fail "ambiguous tpm2.pending must not wipe either unmarked PIN slot"

# Deterministic lock serialization test: wrap flock to signal when __rotate enters
# flock, then publish enrollment before releasing the lock.
reset_fixture
LOCK_READY="$test_tmp/lock-entered"
WRAP_STUBS="$test_tmp/wrap-stubs"
mkdir -p "$WRAP_STUBS"
cat >"$WRAP_STUBS/flock" <<'STUB'
#!/bin/bash
: >"$LOCK_READY"
exec /usr/bin/flock "$@"
STUB
chmod +x "$WRAP_STUBS/flock"

exec 8>"$FAKE_ROOT/run/lock/omarchy-security-tpm2.lock"
flock 8
(
  exec 8>&-
  printf 'rotated-after-lock\0' | env \
    PATH="$WRAP_STUBS:$STUBS:$PATH" \
    LOCK_READY="$LOCK_READY" \
    OMARCHY_SECURITY_TPM2_TEST_ROOT="$FAKE_ROOT" \
    LUKS_DIR="$LUKS_DIR" \
    LOG_DIR="$LOG_DIR" \
    "$SCRIPT" __rotate >/dev/null 2>&1
) &
rot_pid=$!
for _ in $(seq 1 200); do
  [[ -e $LOCK_READY ]] && break
  sleep 0.01
done
[[ -e $LOCK_READY ]] || fail "__rotate reached flock before lock release"
printf 'tpm2-sealed-old' >"$LUKS_DIR/slots/2"
cat >"$LUKS_DIR/tokens/0" <<'EOF'
    "0":{
      "type":"systemd-tpm2",
      "keyslots":["2"],
      "tpm2-pcrs":[7],
      "tpm2-pin":true
    }
EOF
cat >"$LUKS_DIR/tokens/1" <<'EOF'
    "1":{
      "type":"omarchy-tpm2",
      "keyslots":["2"]
    }
EOF
exec 8>&-
wait "$rot_pid" || fail "__rotate completes cleanly after lock release"
[[ -f $LUKS_DIR/slots/0 && ! -e $LUKS_DIR/slots/2 ]] ||
  fail "__rotate waits for lock and wipes newly published stale TPM2 slot"
pass "prerequisites, LUKS1 safety, pending crash journal, and deterministic lock serialization hold"

# 3. Boot splash answer script: TPM2-only fast-path, immediate fail on typo (allowing
# retry #2 via TPM2), recovery key bypasses TPM2, and mixed user/Omarchy token targeting.
ans_tmp="$test_tmp/answer"
mkdir -p "$ans_tmp/run" "$ans_tmp/bin" "$ans_tmp/dev"
touch "$ans_tmp/plugin.so" "$ans_tmp/dev/tpmrm0"
sed -e "1s|#!/usr/bin/ash|#!/bin/sh|" \
    -e "s|/run/omarchy-splash|$ans_tmp/run|g" \
    -e "s|/dev/tpmrm\*|$ans_tmp/dev/tpmrm*|g" \
    "$ROOT/default/splash/answer" >"$ans_tmp/answer"
chmod +x "$ans_tmp/answer"

cat >"$ans_tmp/bin/cryptsetup" <<'STUB'
#!/bin/bash
if [[ $1 == "luksDump" && ${2:-} == "--dump-json-metadata" ]]; then
  if [[ ${TEST_HAS_BARE:-0} == "1" ]]; then
    cat <<'DUMP'
{
  "keyslots":{
    "0":{"type":"luks2"},
    "1":{"type":"luks2"},
    "2":{"type":"luks2"}
  },
  "tokens":{
    "0":{"type":"systemd-recovery","keyslots":["1"]},
    "1":{"type":"systemd-tpm2","keyslots":["2"],"tpm2-pcrs":[7],"tpm2-pin":true},
    "2":{"type":"omarchy-tpm2","keyslots":["2"]}
  }
}
DUMP
  else
    cat <<'DUMP'
{
  "keyslots":{
    "1":{"type":"luks2"},
    "2":{"type":"luks2"},
    "6":{"type":"luks2"}
  },
  "tokens":{
    "0":{"type":"systemd-tpm2","keyslots":["6"],"tpm2-pcrs":[7],"tpm2-pin":true},
    "1":{"type":"systemd-tpm2","keyslots":["2"],"tpm2-pcrs":[7],"tpm2-pin":true},
    "2":{"type":"omarchy-tpm2","keyslots":["2"]},
    "3":{"type":"systemd-recovery","keyslots":["1"]}
  }
}
DUMP
  fi
  exit 0
fi
pw=$(cat)
echo "$*|$pw" >>"$ANS_LOG"
if [[ " $* " == *" --token-id=1 "* ]]; then
  [[ ${TEST_TPM2_FAIL:-0} == "1" ]] && exit 1
  [[ $pw == "my-disk-passphrase" ]] && exit 0
  exit 1
fi
if [[ $pw == "aaaaaaaa-bbbbbbbb-cccccccc-dddddddd-eeeeeeee-ffffffff-gggggggg-hhhhhhhh" ]]; then
  exit 0
fi
if [[ ${TEST_HAS_BARE:-0} == "1" && $pw == "my-disk-passphrase" ]]; then
  exit 0
fi
exit 2
STUB
chmod +x "$ans_tmp/bin/cryptsetup"
mkfifo -m 0600 "$ans_tmp/run/result"

# 3a. Mixed tokens (user PIN token 0 on slot 6, Omarchy PIN token 1 on slot 2,
# recovery slot 1, NO bare passphrase slot): targets ONLY --token-id=1.
ANS_LOG="$ans_tmp/calls-fast.log"
: >"$ANS_LOG"
( cat "$ans_tmp/run/result" >"$ans_tmp/res1" ) &
rpid=$!
printf 'my-disk-passphrase' | PATH="$ans_tmp/bin:$PATH" OMARCHY_TPM2_TOKEN_PLUGIN="$ans_tmp/plugin.so" ANS_LOG="$ANS_LOG" \
  sh "$ans_tmp/answer" 1 cryptsetup open --type luks --key-file=- /dev/nvme0n1p2 root
wait "$rpid"
[[ $(<"$ans_tmp/res1") == ".1 0" ]] || fail "TPM2 fast-path reports success" "$(<"$ans_tmp/res1")"
(( $(wc -l <"$ANS_LOG") == 1 )) || fail "TPM2 fast-path makes single targeted token attempt" "$(<"$ANS_LOG")"
grep -q -- '--token-only --token-id=1' "$ANS_LOG" || fail "targets Omarchy token ID 1 specifically" "$(<"$ANS_LOG")"

# 3b. Typo on TPM2-only drive fails immediately (no wasted Argon2id fallback) AND
# allows retry #2 with the right passphrase to succeed via TPM2!
ANS_LOG="$ans_tmp/calls-typo.log"
: >"$ANS_LOG"
( cat "$ans_tmp/run/result" >"$ans_tmp/res2" ) &
rpid=$!
printf 'wrong-passphrase' | PATH="$ans_tmp/bin:$PATH" OMARCHY_TPM2_TOKEN_PLUGIN="$ans_tmp/plugin.so" ANS_LOG="$ANS_LOG" \
  sh "$ans_tmp/answer" 2 cryptsetup open --type luks --key-file=- /dev/nvme0n1p2 root || true
wait "$rpid"
[[ $(<"$ans_tmp/res2") == ".2 2" ]] || fail "typo on TPM2-only drive exits 2" "$(<"$ans_tmp/res2")"
(( $(wc -l <"$ANS_LOG") == 1 )) || fail "typo on TPM2-only drive skips Argon2id check" "$(<"$ANS_LOG")"

ANS_LOG="$ans_tmp/calls-retry.log"
: >"$ANS_LOG"
( cat "$ans_tmp/run/result" >"$ans_tmp/res3" ) &
rpid=$!
printf 'my-disk-passphrase' | PATH="$ans_tmp/bin:$PATH" OMARCHY_TPM2_TOKEN_PLUGIN="$ans_tmp/plugin.so" ANS_LOG="$ANS_LOG" \
  sh "$ans_tmp/answer" 3 cryptsetup open --type luks --key-file=- /dev/nvme0n1p2 root
wait "$rpid"
[[ $(<"$ans_tmp/res3") == ".3 0" ]] || fail "retry #2 unlocks via TPM2 after typo" "$(<"$ans_tmp/res3")"

# 3c. 256-bit recovery key skips TPM2 completely (no DA lockout strike) and unlocks directly.
ANS_LOG="$ans_tmp/calls-rk.log"
: >"$ANS_LOG"
( cat "$ans_tmp/run/result" >"$ans_tmp/res4" ) &
rpid=$!
printf '%s' "$TEST_RECOVERY_KEY" | PATH="$ans_tmp/bin:$PATH" OMARCHY_TPM2_TOKEN_PLUGIN="$ans_tmp/plugin.so" ANS_LOG="$ANS_LOG" TEST_TPM2_FAIL=1 \
  sh "$ans_tmp/answer" 4 cryptsetup open --type luks --key-file=- /dev/nvme0n1p2 root
wait "$rpid"
[[ $(<"$ans_tmp/res4") == ".4 0" ]] || fail "recovery key unlocks drive when TPM2/PCR7 fails" "$(<"$ans_tmp/res4")"
(( $(wc -l <"$ANS_LOG") == 1 )) || fail "recovery key skips TPM2 attempt completely" "$(<"$ANS_LOG")"
grep -q -- '--key-file=-' "$ANS_LOG" || fail "recovery key goes straight to original cryptsetup command" "$(<"$ANS_LOG")"

# 3d. If a bare passphrase slot still exists (e.g. mid-setup), TPM2 failure falls back cleanly.
ANS_LOG="$ans_tmp/calls-bare.log"
: >"$ANS_LOG"
( cat "$ans_tmp/run/result" >"$ans_tmp/res5" ) &
rpid=$!
printf 'my-disk-passphrase' | PATH="$ans_tmp/bin:$PATH" OMARCHY_TPM2_TOKEN_PLUGIN="$ans_tmp/plugin.so" ANS_LOG="$ANS_LOG" TEST_HAS_BARE=1 TEST_TPM2_FAIL=1 \
  sh "$ans_tmp/answer" 5 cryptsetup open --type luks --key-file=- /dev/nvme0n1p2 root
wait "$rpid"
[[ $(<"$ans_tmp/res5") == ".5 0" ]] || fail "bare passphrase slot still works as fallback when present" "$(<"$ans_tmp/res5")"
(( $(wc -l <"$ANS_LOG") == 2 )) || fail "bare passphrase fallback tries TPM2 then Keyslot 0" "$(<"$ANS_LOG")"
pass "boot splash answer handles TPM2-only fast-path, typo retry, recovery-key bypass, and bare fallback"

# 3e. Console fallback (plymouth ask-for-password when splash is unavailable or
# dismissed via Escape) routes through answer --console so TPM2-only drives
# still unlock with the normal passphrase or 256-bit recovery key.
sed -e "s|/run/omarchy-splash|$ans_tmp/run|g" \
    -e "s|/usr/lib/omarchy-splash/stop|true|g" \
    -e "s|/dev/mapper|$ans_tmp/mapper|g" \
    "$ROOT/default/splash/plymouth" >"$ans_tmp/plymouth"
chmod +x "$ans_tmp/plymouth"
mkdir -p "$ans_tmp/mapper"

ANS_LOG="$ans_tmp/calls-console-tpm2.log"
: >"$ANS_LOG"
printf 'my-disk-passphrase\n' | PATH="$ans_tmp/bin:$PATH" OMARCHY_SPLASH_ANSWER="$ans_tmp/answer" OMARCHY_TPM2_TOKEN_PLUGIN="$ans_tmp/plugin.so" ANS_LOG="$ANS_LOG" \
  sh "$ans_tmp/plymouth" ask-for-password --number-of-tries=1 --command="cryptsetup open --type luks --key-file=- /dev/nvme0n1p2 root" ||
  fail "console fallback unlocks TPM2-only drive with normal disk password"
grep -q -- '--token-only --token-id=1' "$ANS_LOG" || fail "console fallback targets Omarchy TPM2 token" "$(<"$ANS_LOG")"

ANS_LOG="$ans_tmp/calls-console-rk.log"
: >"$ANS_LOG"
printf '%s\n' "$TEST_RECOVERY_KEY" | PATH="$ans_tmp/bin:$PATH" OMARCHY_SPLASH_ANSWER="$ans_tmp/answer" OMARCHY_TPM2_TOKEN_PLUGIN="$ans_tmp/plugin.so" ANS_LOG="$ANS_LOG" TEST_TPM2_FAIL=1 \
  sh "$ans_tmp/plymouth" ask-for-password --number-of-tries=1 --command="cryptsetup open --type luks --key-file=- /dev/nvme0n1p2 root" ||
  fail "console fallback unlocks TPM2-only drive with recovery key"
(( $(wc -l <"$ANS_LOG") == 1 )) || fail "console fallback recovery key bypasses TPM2" "$(<"$ANS_LOG")"
pass "console fallback unlocks TPM2-only drives via TPM2+PIN and recovery key"
