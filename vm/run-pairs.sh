#!/usr/bin/env bash
# Paired runs from one snapshot: a clean twin (background admin/user activity only) and attack twins (the same
# background, with one attack run first). Network unplugged, Defender on. Package label/scenario: pair<REP>_<name>.
# Usage: vm/run-pairs.sh REPS [chain ...]     chains: ransomware credtheft_lateral recon_exfil lolbin_persist
#        ATOMIC=1 vm/run-pairs.sh REPS [group ...]   Atomic Red Team groups from the attack-ready snapshot
set -uo pipefail
cd "$(dirname "$0")/.."
. vm/lib.sh
REPS=${1:-1}; shift || true
if [[ -n "${ATOMIC:-}" ]]; then
    BASE=attack-ready
    items=("$@"); [[ ${#items[@]} -gt 0 ]] || mapfile -t items < <(python3 -c "import json;print('\n'.join(json.load(open('vm/attacks/groups.json'))))")
else
    BASE=clean-used
    items=("$@"); [[ ${#items[@]} -gt 0 ]] || items=(ransomware credtheft_lateral recon_exfil lolbin_persist)
fi
LOGDIR="$RUNS_DIR/attack-logs"; mkdir -p "$LOGDIR"

prep() {   # restore, start, copy scripts, unplug network
    vm_restore "$BASE" >/dev/null && vm_start || return 1
    g mkdir --parents 'C:\WCS\attacks' 'C:\WCS\scenarios' >/dev/null 2>&1 || true
    local f
    for f in Invoke-AttackGroup.ps1 groups.json chains/ransomware.ps1 chains/credtheft_lateral.ps1 chains/recon_exfil.ps1 chains/lolbin_persist.ps1; do g copyto "vm/attacks/$f" "C:\\WCS\\attacks\\$(basename $f)" >/dev/null; done
    g copyto vm/scenarios/Invoke-AdminActivity.ps1 'C:\WCS\scenarios\Invoke-AdminActivity.ps1' >/dev/null
    net_off
}
background() {
    g run --timeout 1800000 --exe "$PSEXE" -- -NoProfile -ExecutionPolicy Bypass -File 'C:\WCS\scenarios\Invoke-AdminActivity.ps1' > "$LOGDIR/$1-background.log" 2>&1
}
finish() {   # finish <label> <scenario> <techniques> <notes>
    wait_guest || { VBoxManage controlvm "$VM" reset; sleep 60; wait_guest; }
    SNAPSHOT_BASE=$BASE collect "$1" "$2" "$3" "$4"
    VBoxManage controlvm "$VM" poweroff >/dev/null 2>&1; sleep 5
}

have() { compgen -G "$RUNS_DIR/$1__$2__*.zip" >/dev/null; }   # package already collected: restart-safe
for rep in $(seq 1 "$REPS"); do
    tag="pair${rep}${ATOMIC:+a}"
    echo "### $tag clean twin"
    if have clean "${tag}_background"; then :; elif prep; then background "$tag-clean"; finish clean "${tag}_background" "" "paired clean twin $tag: background admin activity only, network unplugged, Defender on"; fi
    for it in "${items[@]}"; do
        have attack "${tag}_$it" && continue
        echo "### $tag $it"
        prep || { echo "VM did not start"; continue; }
        if [[ -n "${ATOMIC:-}" ]]; then
            g run --timeout 3600000 --exe "$PSEXE" -- -NoProfile -ExecutionPolicy Bypass -File 'C:\WCS\attacks\Invoke-AttackGroup.ps1' -Group "$it" > "$LOGDIR/$tag-$it.log" 2>&1
            tech=$(python3 -c "import json;print(';'.join(json.load(open('vm/attacks/groups.json'))['$it']))")
        else
            g run --timeout 1800000 --exe "$PSEXE" -- -NoProfile -ExecutionPolicy Bypass -File "C:\\WCS\\attacks\\$it.ps1" > "$LOGDIR/$tag-$it.log" 2>&1
            tech=""
        fi
        # Defender blocked the script itself in the first attempt (no attack ran): never collect such a package
        if grep -q 'ScriptContainedMaliciousContent\|has been blocked' "$LOGDIR/$tag-$it.log" 2>/dev/null; then
            echo "ATTACK BLOCKED BEFORE RUNNING ($tag $it), package skipped" >&2; VBoxManage controlvm "$VM" poweroff >/dev/null 2>&1; continue
        fi
        background "$tag-$it"   # the attack runs first (as in run-chains.sh), ordinary admin activity follows
        finish attack "${tag}_$it" "$tech" "paired attack twin $tag: $it first, then background admin activity; network unplugged, Defender on"
    done
done
echo "### all done"
