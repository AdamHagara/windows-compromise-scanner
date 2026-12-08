#!/usr/bin/env bash
# Builds the attack-ready snapshot (once) and collects one labelled attack package per
# Atomic Red Team group, each from a fresh restore with the VM's network cable unplugged.
# Usage: vm/run-attacks.sh [group ...]     (default: all groups in vm/attacks/groups.json)
set -uo pipefail
cd "$(dirname "$0")/.."
. vm/lib.sh
BASE=clean-apps
READY=attack-ready
LOGDIR="$RUNS_DIR/attack-logs"; mkdir -p "$LOGDIR"

copy_attack_files() {
    g mkdir --parents 'C:\WCS\attacks' >/dev/null 2>&1 || true
    local f; for f in Install-Art.ps1 Invoke-AttackGroup.ps1 groups.json; do
        g copyto "$WCS_ROOT/vm/attacks/$f" "C:\\WCS\\attacks\\$f"
    done
}

if ! VBoxManage snapshot "$VM" list 2>/dev/null | grep -q "Name: $READY "; then
    echo "### building $READY from $BASE"
    vm_restore "$BASE" >/dev/null && vm_start || exit 1
    copy_attack_files
    g run --timeout 5400000 --exe "$PSEXE" -- -NoProfile -ExecutionPolicy Bypass -File 'C:\WCS\attacks\Install-Art.ps1' > "$LOGDIR/install-art.log" 2>&1
    grep -q 'Invoke-AtomicTest.*not recognized' "$LOGDIR/install-art.log" && { echo "ART install failed, see $LOGDIR/install-art.log"; exit 1; }
    vm_reboot
    # Clean package from the same state, so "ART is installed" is not a shortcut to the attack label
    SNAPSHOT_BASE=$BASE collect clean art-installed "" "clean-apps + Atomic Red Team installed with prerequisites and Defender exclusion for C:\\AtomicRedTeam; no test executed"
    vm_shutdown
    VBoxManage snapshot "$VM" take "$READY" --description "clean-apps + Invoke-AtomicRedTeam, atomics and prerequisites; powered off" >/dev/null
fi

groups=("$@")
[[ ${#groups[@]} -gt 0 ]] || mapfile -t groups < <(python3 -c "import json;print('\n'.join(json.load(open('vm/attacks/groups.json'))))")
for grp in "${groups[@]}"; do
    echo "### $grp"
    vm_restore "$READY" >/dev/null && vm_start || { echo "VM did not start"; continue; }
    copy_attack_files
    net_off   # isolated: nothing from the tests can reach the internet or the laptop's network
    g run --timeout 3600000 --exe "$PSEXE" -- -NoProfile -ExecutionPolicy Bypass -File 'C:\WCS\attacks\Invoke-AttackGroup.ps1' -Group "$grp" > "$LOGDIR/$grp.log" 2>&1
    g copyfrom "C:\\WCS\\attacks\\executed-$grp.csv" "$LOGDIR/executed-$grp.csv" >/dev/null 2>&1
    wait_guest || { VBoxManage controlvm "$VM" reset; sleep 60; wait_guest; }
    tech=$(python3 -c "import json;print(';'.join(json.load(open('vm/attacks/groups.json'))['$grp']))")
    ran=$(($(wc -l < "$LOGDIR/executed-$grp.csv" 2>/dev/null || echo 1) - 1))
    SNAPSHOT_BASE=$READY collect attack "$grp" "$tech" "Atomic Red Team group $grp, $ran tests run without cleanup, network unplugged, Defender on (exclusion for C:\\AtomicRedTeam); per-test list in attack-logs/executed-$grp.csv"
    VBoxManage controlvm "$VM" poweroff >/dev/null 2>&1
    sleep 5
done
echo "### all done"
