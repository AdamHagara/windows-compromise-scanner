# Helpers for driving the win11-lab VM. Source this file: . vm/lib.sh
# All commands run as the built-in Administrator (full token).

VM="${VM:-win11-lab}"
WCS_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LAB_DIR="$WCS_ROOT/vm"
RUNS_DIR="$WCS_ROOT/test-runs"
LABELS="$RUNS_DIR/labels.csv"
PSEXE='C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'

# shellcheck disable=SC1091
source "$LAB_DIR/lab-credentials.txt"
_PW="$LAB_DIR/.apw"
( umask 077; printf '%s' "$admin_password" > "$_PW" )

g() { VBoxManage guestcontrol "$VM" --username Administrator --passwordfile "$_PW" "$@"; }

# Run a PowerShell command string in the guest. Usage: gps 'Get-Process | select -First 3'
gps() {
    local enc
    enc=$(printf '%s' "\$ProgressPreference='SilentlyContinue'; $1" | iconv -f utf-8 -t utf-16le | base64 -w0)
    g run --timeout "${GPS_TIMEOUT:-3600000}" --exe "$PSEXE" -- -NoProfile -NonInteractive -ExecutionPolicy Bypass -OutputFormat Text -EncodedCommand "$enc"
}

vm_state() { VBoxManage showvminfo "$VM" --machinereadable | sed -n 's/^VMState="\(.*\)"/\1/p'; }

wait_guest() {
    local i
    for i in $(seq 1 ${WAIT_TRIES:-90}); do
        g run --exe 'C:\Windows\System32\cmd.exe' -- /c ver >/dev/null 2>&1 && return 0
        sleep 10
    done
    echo "guest execution service not reachable" >&2; return 1
}

# After restoring a live (running) snapshot VBoxService in the guest does not answer, so
# fall back to a hard reset, which boots Windows normally.
vm_start() {
    [[ "$(vm_state)" == running ]] || VBoxManage startvm "$VM" --type headless >/dev/null
    wait_guest && return 0
    echo "resetting VM so VBoxService starts" >&2
    VBoxManage controlvm "$VM" reset; sleep 60; wait_guest
}

vm_shutdown() {
    [[ "$(vm_state)" == running ]] || return 0
    g run --exe 'C:\Windows\System32\shutdown.exe' -- /s /t 0 >/dev/null 2>&1 || true
    sleep 20; VBoxManage controlvm "$VM" acpipowerbutton >/dev/null 2>&1 || true
    local i; for i in $(seq 1 120); do [[ "$(vm_state)" == poweroff ]] && return 0; sleep 5; done
    VBoxManage controlvm "$VM" poweroff
}

vm_reboot() {
    g run --exe 'C:\Windows\System32\shutdown.exe' -- /r /t 0 >/dev/null 2>&1 || true
    sleep 45; wait_guest
}

vm_restore() {   # vm_restore <snapshot>
    if [[ "$(vm_state)" == running ]]; then VBoxManage controlvm "$VM" poweroff >/dev/null; fi
    local i; for i in $(seq 1 30); do [[ "$(vm_state)" == poweroff || "$(vm_state)" == saved ]] && break; sleep 2; done
    VBoxManage snapshot "$VM" restore "$1"
    # A live snapshot restores into "saved"; discard that so the VM cold-boots (VBoxService
    # does not answer after resuming such a state anyway) and the CPU limit can be applied.
    [[ "$(vm_state)" == saved ]] && VBoxManage discardstate "$VM"
    # snapshots carry their own CPU settings; keep the laptop quiet
    VBoxManage modifyvm "$VM" --cpus "${VM_CPUS:-4}" --cpu-execution-cap "${VM_CPU_CAP:-100}"
}

net_off() { VBoxManage controlvm "$VM" setlinkstate1 off; }
net_on()  { VBoxManage controlvm "$VM" setlinkstate1 on; }

# collect <label> <scenario> <techniques> <notes>
# Runs the collector, copies the ZIP to test-runs/ and appends a row to labels.csv.
collect() {
    local label="$1" scenario="$2" techniques="$3" notes="$4" out zip dest sha
    mkdir -p "$RUNS_DIR"
    [[ -f "$LABELS" ]] || echo "file,label,scenario,techniques,snapshot_base,collected_utc,sha256,notes" > "$LABELS"
    g mkdir --parents 'C:\WCS' >/dev/null 2>&1 || true
    g copyto "$WCS_ROOT/collector/Invoke-WcsCollection.ps1" 'C:\WCS\Invoke-WcsCollection.ps1'
    local try
    for try in 1 2; do
        out=$(g run --timeout 1800000 --exe "$PSEXE" -- -NoProfile -ExecutionPolicy Bypass \
              -File 'C:\WCS\Invoke-WcsCollection.ps1' -OutputPath 'C:\WCS\out' 2>&1)
        printf '%s\n' "$out" | grep -q 'Package:' && break
        echo "collector run $try gave no package, retrying" >&2; sleep 30; wait_guest
    done
    printf '%s\n' "$out" | grep -E 'WARN|ERROR|Done' >&2
    zip=$(printf '%s\n' "$out" | sed -n 's/.*Package: \(.*\.zip\).*/\1/p' | tr -d '\r' | tail -1)
    [[ -n "$zip" ]] || { echo "collector produced no package" >&2; return 1; }
    dest="$RUNS_DIR/${label}__${scenario}__${zip##*\\}"
    g copyfrom "$zip" "$dest"
    g run --exe 'C:\Windows\System32\cmd.exe' -- /c rmdir /s /q 'C:\WCS\out' >/dev/null 2>&1 || true
    sha=$(sha256sum "$dest" | cut -d' ' -f1)
    printf '%s,%s,%s,"%s",%s,%s,%s,"%s"\n' "$(basename "$dest")" "$label" "$scenario" "$techniques" \
        "${SNAPSHOT_BASE:-}" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$sha" "$notes" >> "$LABELS"
    echo "saved $dest"
}
