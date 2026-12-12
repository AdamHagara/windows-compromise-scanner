#!/usr/bin/env bash
# Scripted multi-stage intrusion chains (vm/attacks/Invoke-Chain.ps1) from the lived-in snapshot.
# Usage: vm/run-chains.sh [chain ...]   (default: all four)
set -uo pipefail
cd "$(dirname "$0")/.."
. vm/lib.sh
BASE=${BASE:-clean-used}
LOGDIR="$RUNS_DIR/attack-logs"; mkdir -p "$LOGDIR"
chains=("$@"); [[ ${#chains[@]} -gt 0 ]] || chains=(ransomware credtheft_lateral recon_exfil lolbin_persist)
for c in "${chains[@]}"; do
    echo "### chain $c"
    vm_restore "$BASE" >/dev/null && vm_start || { echo "VM did not start"; continue; }
    g mkdir --parents 'C:\WCS\attacks' >/dev/null 2>&1 || true
    g copyto vm/attacks/Invoke-Chain.ps1 'C:\WCS\attacks\Invoke-Chain.ps1'
    net_off
    g run --timeout 1800000 --exe "$PSEXE" -- -NoProfile -ExecutionPolicy Bypass -File 'C:\WCS\attacks\Invoke-Chain.ps1' -Chain "$c" > "$LOGDIR/chain-$c.log" 2>&1
    wait_guest || { VBoxManage controlvm "$VM" reset; sleep 60; wait_guest; }
    SNAPSHOT_BASE=$BASE collect attack "chain_$c" "" "scripted multi-stage chain $c (non-Atomic), network unplugged, Defender on"
    VBoxManage controlvm "$VM" poweroff >/dev/null 2>&1; sleep 5
done
echo "### all done"
