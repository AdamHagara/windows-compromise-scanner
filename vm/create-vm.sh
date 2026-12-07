#!/usr/bin/env bash
# Creates the win11-lab VirtualBox VM and starts an unattended Windows 11 install.
# Usage: vm/create-vm.sh   (run from anywhere; paths are relative to this script)
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
VM="${VM:-win11-lab}"
WIN_ISO="${WIN_ISO:-$(ls "$HERE"/iso/*CLIENTENTERPRISEEVAL*en-us.iso | head -1)}"
GA_ISO="${GA_ISO:-$HERE/iso/VBoxGuestAdditions_7.2.6.iso}"
CREDS="$HERE/lab-credentials.txt"
VM_DIR="$(VBoxManage list systemproperties | sed -n 's/^Default machine folder: *//p')/$VM"

if VBoxManage showvminfo "$VM" >/dev/null 2>&1; then
    echo "VM $VM already exists, not touching it." >&2
    exit 1
fi

# Test-only credentials for the lab VM, kept locally (mode 600), never committed.
if [[ ! -f "$CREDS" ]]; then
    umask 077
    {
        echo "user=analyst"
        echo "user_password=$(openssl rand -base64 18 | tr -d '/+=' | cut -c1-16)"
        echo "admin_password=$(openssl rand -base64 18 | tr -d '/+=' | cut -c1-16)"
    } > "$CREDS"
fi
# shellcheck disable=SC1090
source "$CREDS"
umask 077
printf '%s' "$user_password"  > "$HERE/.user-pw"
printf '%s' "$admin_password" > "$HERE/.admin-pw"
trap 'rm -f "$HERE/.user-pw" "$HERE/.admin-pw"' EXIT

VBoxManage createvm --name "$VM" --ostype Windows11_64 --register
VBoxManage modifyvm "$VM" \
    --memory 8192 --cpus 4 --vram 128 --graphicscontroller vboxsvga \
    --firmware efi --tpm-type 2.0 --nic1 nat --audio-enabled off \
    --clipboard-mode bidirectional --usb-xhci on
VBoxManage createmedium disk --filename "$VM_DIR/$VM.vdi" --size 81920 --format VDI
VBoxManage storagectl "$VM" --name SATA --add sata --controller IntelAhci --portcount 4
VBoxManage storageattach "$VM" --storagectl SATA --port 0 --device 0 --type hdd --medium "$VM_DIR/$VM.vdi"

mkdir -p "$HOME/vm-share"
VBoxManage sharedfolder add "$VM" --name vm-share --hostpath "$HOME/vm-share" --automount

VBoxManage unattended install "$VM" \
    --iso="$WIN_ISO" \
    --user="$user" --user-password-file="$HERE/.user-pw" \
    --admin-password-file="$HERE/.admin-pw" \
    --full-user-name="Lab Analyst" \
    --install-additions --additions-iso="$GA_ISO" \
    --locale=en_US --country=SK --time-zone="Central Europe Standard Time" \
    --hostname="$VM.lab.local" \
    --image-index="${IMAGE_INDEX:-1}" \
    --start-vm=headless

echo "Install started. Watch it with: VBoxManage showvminfo $VM | grep State"
