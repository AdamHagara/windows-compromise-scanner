# Lab VM and collector test: status (2026-12-07)

## VM `win11-lab`

- VirtualBox 7.2.6 (Ubuntu package). KVM is loaded on the laptop but `enable_virt_at_load=N`, so it does not conflict with VirtualBox.
- Windows 11 Enterprise Evaluation 26H2, en-US, build 26300.9457 (ISO SHA256 matches Microsoft's KB5130867 list). 8 GB RAM, 4 CPUs, 80 GB VDI, EFI, TPM 2.0, NAT.
- Created with `vm/create-vm.sh` (unattended install + Guest Additions 7.2.6). Test passwords are in `vm/lab-credentials.txt` (mode 600). Do not publish that file.
- Configured with `vm/Set-LabLogging.ps1`: time zone Central Europe, audit 4688 with command line, logon/account/group auditing, PowerShell 4103/4104, larger logs, Sysmon 15.22 with sysmon-modular `sysmonconfig.xml`.
- Snapshot **`clean-state-sysmon`** taken with the VM powered off. Restore it before each test.
- The VM is currently powered off.

### Manual steps that were needed (not yet automated in create-vm.sh)

1. On the first boot after the unattended install, VBoxService was stopped. It was started from an elevated PowerShell in the VM (typed via `VBoxManage controlvm keyboardputstring`). After that it starts on its own, also after a reboot. A restart-on-failure policy was set with `sc failure`.
2. `guestcontrol` as the `analyst` account gets a filtered UAC token (medium integrity), so the collector would run without admin rights. The built-in `Administrator` was enabled (`net user Administrator /active:yes`); its password is `admin_password` from `lab-credentials.txt`. `guestcontrol` as Administrator gets a full token (high integrity).
3. Unattended setup ignored `--time-zone=CET` and left Pacific time. `create-vm.sh` now passes the Windows time zone name; `Set-LabLogging.ps1` also sets it with `tzutil`.

## Running the collector in the VM

```bash
vm/run-collector.sh            # starts the VM if needed, runs the collector, copies the ZIP to test-runs/
```

## Collector test results

- Run 1 (`test-runs/WCS_WIN11-LAB_20261207T142557Z.zip`, original script): all 11 steps OK, 1 warning (TaskScheduler/Operational log disabled, which is the Windows default). Bugs found:
  - ZIP entries used `\` as separator (.NET Framework `CreateFromDirectory`), so Python `zipfile` sees no folders. Fixed: entries are written one by one with `/`.
  - `collection.log` changed after its hash was put in the manifest. Fixed: the summary is written before the manifest, later lines go only to the console.
  - `context/auditpol.csv` had an empty line after every row. Fixed.
  - Registry keys mixed `HKLM:\...` and `HKEY_LOCAL_MACHINE\...`. Fixed: always `HKEY_LOCAL_MACHINE\` / `HKEY_USERS\`.
  - Bare names such as `autocheck` or `msv1_0` were checked as files relative to the current folder. Fixed: they are recorded with `Resolved: false`.
  - `%LOCALAPPDATA%` in a user's scheduled task was expanded for the collector's account, so the OneDrive task looked like it pointed to a missing file. Fixed: resolved against the task account's profile.
  - Log line showed `( records)` for a disabled log. Fixed.
- Run 2 (`test-runs/WCS_WIN11-LAB_20261207T142812Z.zip`, fixed script): all 11 steps OK, same single expected warning, 412 files, all manifest hashes verified on Linux, ZIP opens correctly with Python `zipfile`. **This is the clean-system sample.**
- Remaining real "missing file" in a clean system: task `USO_UxBroker` points to `MusNotification.exe`, which does not exist on 26H2. The analyzer should not treat that alone as suspicious.

## Next steps

- Run the Python analyzer on run 2 and count false positives on this clean system.
- Test the collector without admin rights (as `analyst`) and with `-Days`, `-UseVss`, `-NoFileInfo`.
