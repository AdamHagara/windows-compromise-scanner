#!/usr/bin/env bash
# Runs the collector inside the win11-lab VM as the built-in Administrator (full, elevated token)
# and copies the resulting ZIP to test-runs/. Extra arguments go to the collector, e.g. -Days 7.
# Usage: vm/run-collector.sh [collector args...]
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(dirname "$HERE")"
VM="${VM:-win11-lab}"
PS='C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'

# shellcheck disable=SC1091
source "$HERE/lab-credentials.txt"
umask 077
PW="$HERE/.apw"
printf '%s' "$admin_password" > "$PW"
trap 'rm -f "$PW"' EXIT
G=(VBoxManage guestcontrol "$VM" --username Administrator --passwordfile "$PW")

if ! VBoxManage showvminfo "$VM" --machinereadable | grep -q 'VMState="running"'; then
    VBoxManage startvm "$VM" --type headless
fi
echo "Waiting for the guest execution service..."
for _ in $(seq 1 60); do
    "${G[@]}" run --exe 'C:\Windows\System32\cmd.exe' -- /c ver >/dev/null 2>&1 && break
    sleep 10
done

"${G[@]}" mkdir --parents 'C:\WCS' 2>/dev/null || true
"${G[@]}" copyto "$ROOT/collector/Invoke-WcsCollection.ps1" 'C:\WCS\Invoke-WcsCollection.ps1'
out=$("${G[@]}" run --exe "$PS" -- -NoProfile -ExecutionPolicy Bypass \
      -File 'C:\WCS\Invoke-WcsCollection.ps1' -OutputPath 'C:\WCS\out' "$@" 2>&1 | tee /dev/stderr)
zip=$(printf '%s\n' "$out" | sed -n 's/.*Package: \(.*\.zip\).*/\1/p' | tr -d '\r' | tail -1)
[[ -n "$zip" ]] || { echo "No package reported by the collector" >&2; exit 1; }
mkdir -p "$ROOT/test-runs"
dest="$ROOT/test-runs/${zip##*\\}"
"${G[@]}" copyfrom "$zip" "$dest"
sha256sum "$dest"
