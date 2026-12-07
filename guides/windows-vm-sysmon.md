# Windows virtual machine with Sysmon in VirtualBox (Ubuntu)

Guide for the Windows Compromise Scanner project. Verified on 7 December 2026: Sysmon v15.22, sysmon-modular configuration (Balanced profile), Windows 11 Enterprise Evaluation (90 days).

Result: a Windows 11 VM that, in addition to the standard logs, also records Sysmon events (processes with command lines, network connections, registry changes, file creation…) and that you can roll back to a clean state at any time with a snapshot.

Total time: about 1.5 to 2 hours, most of it downloading and installing Windows.

---

## 0. What you need

- A laptop with at least 16 GB RAM (8 GB works, but slowly) and about 100 GB of free space.
- Virtualization enabled in BIOS/UEFI (Intel VT-x or AMD-V/SVM).

Check it in a terminal on Ubuntu:

```bash
egrep -c '(vmx|svm)' /proc/cpuinfo
```

If it prints 0, virtualization is disabled: reboot, enter the BIOS (usually F2, F10, Del or Esc) and enable "Intel Virtualization Technology" / "SVM Mode".

---

## 1. Installing VirtualBox on Ubuntu

The simplest option is VirtualBox straight from the Ubuntu repository, because it handles Secure Boot on its own (it signs the kernel modules):

```bash
sudo apt update
sudo apt install -y virtualbox virtualbox-guest-additions-iso
```

If Secure Boot is enabled on your computer, the installation will ask you for a password (MOK). Enter any password, remember it and reboot. After the reboot a blue "Perform MOK management" screen appears: choose **Enroll MOK → Continue → Yes**, enter that password and **Reboot**.

Check:

```bash
vboxmanage -v
```

**Alternative (latest version 7.2 from Oracle)**, if the Ubuntu one causes problems:

```bash
wget -O- https://www.virtualbox.org/download/oracle_vbox_2016.asc | sudo gpg --dearmor --yes --output /usr/share/keyrings/oracle-virtualbox-2016.gpg
echo "deb [arch=amd64 signed-by=/usr/share/keyrings/oracle-virtualbox-2016.gpg] http://download.virtualbox.org/virtualbox/debian $(. /etc/os-release && echo "$VERSION_CODENAME") contrib" | sudo tee /etc/apt/sources.list.d/virtualbox.list
sudo apt update
sudo apt install -y virtualbox-7.2
```

(Not both at once: before this alternative, first run `sudo apt remove virtualbox`.)

### Common error: VERR_VMX_IN_VMX_ROOT_MODE / "VT-x is being used by another hypervisor"

On newer Ubuntu kernels, KVM takes over virtualization. Fix:

```bash
sudo modprobe -r kvm_intel kvm   # on AMD: sudo modprobe -r kvm_amd kvm
```

Permanently (KVM won't load after a reboot):

```bash
echo -e "blacklist kvm_intel\nblacklist kvm_amd\nblacklist kvm" | sudo tee /etc/modprobe.d/blacklist-kvm.conf
```

---

## 2. Downloading Windows 11 Enterprise Evaluation

1. Open https://www.microsoft.com/en-us/evalcenter/evaluate-windows-11-enterprise
2. Fill in the form and download **ISO – Enterprise, 64-bit, English (United States)**.
   I recommend the English version on purpose: the `auditpol` commands below use English category names, and most datasets and Sigma rules assume English.
3. The license is valid for 90 days. That doesn't matter to us, because we'll take a snapshot and can reinstall the VM at any time.

---

## 3. Creating the virtual machine

Start VirtualBox and click **New**:

| Setting | Value |
|---|---|
| Name | `win11-lab` |
| ISO Image | the downloaded ISO |
| Type / Version | Microsoft Windows / Windows 11 (64-bit) |
| **Skip Unattended Installation** | **checked** (we'll install manually, with a local account) |
| Base Memory | 8192 MB (with 8 GB RAM in the laptop, use 4096 MB) |
| Processors | 2 to 4 |
| Enable EFI | on (default for Windows 11) |
| Hard Disk | new, VDI, dynamically allocated, **80 GB** |

After creating it, open **Settings** and check:

- **System → Motherboard:** TPM = v2.0, Secure Boot enabled (VirtualBox sets this itself for the Windows 11 type).
- **Display → Screen:** Video Memory at maximum (128 MB).
- **Network → Adapter 1:** NAT (enough for now, the VM will have internet access).

---

## 4. Installing Windows

1. Start the VM (**Start**). If "Press any key to boot from CD" appears, press a key.
2. Leave the language as English; you can set the time format and keyboard to Slovak.
3. **Install now → Windows 11 Enterprise Evaluation** → accept the license → **Custom: Install Windows only** → select the empty disk → Next.
4. During account setup you don't want a Microsoft account. In the Enterprise edition choose **Sign-in options → Domain join instead**. This creates a local account, e.g. `analyst` with a password.
5. For the privacy questions (location, diagnostics…) feel free to turn everything off.

---

## 5. Guest Additions and a shared folder

Guest Additions improve performance, resolution and the clipboard, and we'll use the shared folder to move logs to Ubuntu.

1. In the VM window: **Devices → Insert Guest Additions CD image…**
2. In Windows, open File Explorer, open the CD drive and run `VBoxWindowsAdditions.exe`. Click through everything and restart the VM.
3. On Ubuntu, create a folder:
   ```bash
   mkdir -p ~/vm-share
   ```
4. In VirtualBox: **Settings → Shared Folders → +**, Folder Path `~/vm-share`, Folder Name `vm-share`, check **Auto-mount** (leave Read-only off).
5. I also recommend **Devices → Shared Clipboard → Bidirectional**, so you can copy commands from this guide.

The folder appears in Windows as a network drive (usually `E:` or `Z:`), or as `\\VBOXSVR\vm-share`.

---

## 6. Enabling important Windows logs

By default Windows doesn't record many things. Open **PowerShell as Administrator** (Start → type PowerShell → right-click → Run as administrator) and run:

```powershell
# Process creation auditing (4688) and its command line
auditpol /set /subcategory:"Process Creation" /success:enable /failure:enable
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f

# Logons, accounts, groups, services, scheduled tasks
auditpol /set /subcategory:"Logon" /success:enable /failure:enable
auditpol /set /subcategory:"Special Logon" /success:enable
auditpol /set /subcategory:"User Account Management" /success:enable /failure:enable
auditpol /set /subcategory:"Security Group Management" /success:enable
auditpol /set /subcategory:"Security System Extension" /success:enable
auditpol /set /subcategory:"Other Object Access Events" /success:enable /failure:enable

# PowerShell Script Block Logging (4104) and Module Logging (4103)
reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" /v EnableScriptBlockLogging /t REG_DWORD /d 1 /f
reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging" /v EnableModuleLogging /t REG_DWORD /d 1 /f
reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging\ModuleNames" /v "*" /t REG_SZ /d "*" /f

# Larger logs so old events aren't overwritten right away (1 GB / 256 MB)
wevtutil sl Security /ms:1073741824
wevtutil sl "Microsoft-Windows-PowerShell/Operational" /ms:268435456
wevtutil sl System /ms:268435456
```

Check: `auditpol /get /category:*` should show "Success" / "Success and Failure" for the items above.

---

## 7. Installing Sysmon

We use standalone Sysmon from Sysinternals (currently v15.22) and the **sysmon-modular** configuration by Olaf Hartong, **Balanced** profile (`sysmonconfig.xml`). It is mapped to MITRE ATT&CK, regularly maintained, and captures enough for detection without flooding the disk. (A well-known alternative is SwiftOnSecurity sysmon-config, but it is updated less often now.)

In the same administrator PowerShell:

```powershell
New-Item -ItemType Directory -Force C:\Sysmon | Out-Null
cd C:\Sysmon

# Sysmon from Microsoft
Invoke-WebRequest https://download.sysinternals.com/files/Sysmon.zip -OutFile Sysmon.zip
Expand-Archive Sysmon.zip -DestinationPath C:\Sysmon -Force

# sysmon-modular configuration (Balanced)
Invoke-WebRequest https://github.com/olafhartong/sysmon-modular/releases/latest/download/sysmonconfig.xml -OutFile sysmonconfig.xml

# Install with the service and configuration
.\Sysmon64.exe -accepteula -i C:\Sysmon\sysmonconfig.xml

# Larger Sysmon log (1 GB)
wevtutil sl "Microsoft-Windows-Sysmon/Operational" /ms:1073741824
```

Changing the configuration later (without reinstalling): `.\Sysmon64.exe -c C:\Sysmon\new-config.xml`

> **Note on built-in Sysmon:** newer Windows 11 builds also ship Sysmon as an optional system feature (`Enable-WindowsOptionalFeature -Online -FeatureName Sysmon`). Don't mix it with the standalone one: both can't work at the same time. For this project stick with standalone Sysmon, because the datasets and tools such as Hayabusa and Chainsaw work with it.

---

## 8. Verifying that it works

```powershell
Get-Service Sysmon64                     # Status: Running

# Trigger an event and check whether Sysmon captured it
whoami
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=1} -MaxEvents 5 |
  Select-Object TimeCreated, @{n='Process';e={$_.Properties[4].Value}}, @{n='Command';e={$_.Properties[10].Value}}
```

`whoami.exe` should be among the results. Graphically: **Event Viewer → Applications and Services Logs → Microsoft → Windows → Sysmon → Operational**.

Also check the PowerShell log: in Event Viewer, **Microsoft → Windows → PowerShell → Operational** should be getting 4104 events.

The most important Sysmon Event IDs for the project: 1 (process creation), 3 (network connection), 7 (DLL load), 8 (CreateRemoteThread), 10 (process access, e.g. LSASS), 11 (file creation), 12/13 (registry), 22 (DNS query), 23/26 (file deletion).

---

## 9. Snapshot of the clean state

The VM is now ready and clean. Shut it down (**Start → Shut down**) and in VirtualBox: select the VM → **Snapshots → Take**, name it `clean-state-sysmon`.

Before every simulated attack you can return here (**Restore**). This also takes care of the end of the 90-day license: just reinstall the VM following steps 3 to 9.

---

## 10. Exporting logs to Ubuntu

When you want to analyze the logs on the laptop (Python analyzer, Hayabusa, Chainsaw), in an administrator PowerShell:

```powershell
$dest = "\\VBOXSVR\vm-share\$(Get-Date -Format yyyyMMdd-HHmm)"
New-Item -ItemType Directory -Force $dest | Out-Null
wevtutil epl "Microsoft-Windows-Sysmon/Operational" "$dest\sysmon.evtx"
wevtutil epl Security "$dest\security.evtx"
wevtutil epl System "$dest\system.evtx"
wevtutil epl "Microsoft-Windows-PowerShell/Operational" "$dest\powershell.evtx"
```

The files will appear in `~/vm-share` on Ubuntu. Our PowerShell collector will replace this step later.

---

## Security notes for later

- While the VM is only used to collect normal logs, leave Windows Defender on and the network on NAT.
- When attack simulations come (e.g. Atomic Red Team), Defender will block some tests. At that point we'll add exclusions, and before running anything dangerous we'll **disconnect the shared folder and clipboard** and switch the network to **Host-only** or **Internal Network**, so nothing can reach the laptop.
- Don't run real malware in this VM without these precautions.

---

## Sources

- Sysmon (Microsoft Sysinternals): https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon
- Built-in Sysmon in Windows 11: https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/how-to-enable-sysmon
- sysmon-modular: https://github.com/olafhartong/sysmon-modular
- Windows 11 Enterprise Evaluation: https://www.microsoft.com/en-us/evalcenter/evaluate-windows-11-enterprise
- VirtualBox 7.2 on Ubuntu: https://linuxiac.com/how-to-install-virtualbox-on-ubuntu-24-04-lts
