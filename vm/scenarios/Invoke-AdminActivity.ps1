# Clean scenario: legitimate administration that looks like attacker behaviour on the surface.
# These are the cases where a detector most easily produces false positives:
# new accounts, group changes, scheduled tasks, services, Run keys, RDP/WinRM, PsExec,
# discovery commands, encoded PowerShell, certutil, log size changes.
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
$tools = 'C:\Tools'
New-Item -ItemType Directory -Force "$tools\Scripts" | Out-Null

function Step([string]$Name, [scriptblock]$Do) {
    Write-Output "== $Name"
    try { & $Do } catch { Write-Output "   failed: $($_.Exception.Message)" }
}

Step 'inventory commands an admin runs' {
    whoami /all | Out-Null; hostname | Out-Null; systeminfo | Out-Null; ipconfig /all | Out-Null
    net user | Out-Null; net localgroup administrators | Out-Null; netstat -ano | Out-Null
    tasklist /v | Out-Null; Get-CimInstance Win32_Product | Select-Object -First 5 | Out-Null
    Get-NetFirewallProfile | Out-Null; route print | Out-Null; arp -a | Out-Null; quser 2>$null | Out-Null
    wmic os get caption,version 2>$null | Out-Null; nltest /dsgetdc: 2>$null | Out-Null
}

Step 'new local user for a family member, added to Users and then Administrators' {
    $pw = ConvertTo-SecureString ('Lab-' + [guid]::NewGuid().ToString('N').Substring(0, 12) + '!') -AsPlainText -Force
    New-LocalUser -Name 'maria' -Password $pw -FullName 'Maria' -Description 'Family account' | Out-Null
    Add-LocalGroupMember -Group 'Users' -Member 'maria'
    Add-LocalGroupMember -Group 'Administrators' -Member 'maria'
    net user helpdesk ('Hd-' + [guid]::NewGuid().ToString('N').Substring(0, 10) + '!') /add /comment:"IT support" | Out-Null
}

Step 'backup script as a scheduled task running as SYSTEM' {
    @'
$src = 'C:\Users\Public\Documents'
$dst = 'C:\Backup\' + (Get-Date -Format yyyyMMdd)
robocopy $src $dst /MIR /R:1 /W:1 /NFL /NDL | Out-Null
'@ | Set-Content "$tools\Scripts\backup.ps1"
    $a = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -File $tools\Scripts\backup.ps1"
    $t = New-ScheduledTaskTrigger -Daily -At 2am
    Register-ScheduledTask -TaskName 'Nightly Backup' -Action $a -Trigger $t -User 'SYSTEM' -RunLevel Highest -Force | Out-Null
    Start-ScheduledTask -TaskName 'Nightly Backup'
    schtasks /create /tn "Cleanup Temp" /tr "cmd.exe /c del /q /s %TEMP%\*" /sc weekly /d SUN /st 03:00 /ru SYSTEM /f | Out-Null
}

Step 'Run key and Startup shortcut for a tray app' {
    New-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -Name 'Notepad++Helper' -Value '"C:\Program Files\Notepad++\notepad++.exe" -systemtray' -Force | Out-Null
    $s = (New-Object -ComObject WScript.Shell).CreateShortcut("$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp\Process Explorer.lnk")
    $s.TargetPath = 'C:\Tools\Sysinternals\procexp64.exe'; $s.Arguments = '/t'; $s.Save()
}

Step 'install a service (legitimate monitoring agent stand-in)' {
    sc.exe create LabMonitor binPath= "`"C:\Windows\System32\svchost.exe`" -k LabMonitor" start= demand DisplayName= "Lab Monitoring Agent" | Out-Null
    sc.exe description LabMonitor "Collects performance counters for the IT department" | Out-Null
}

Step 'enable RDP and WinRM, open firewall' {
    Set-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server' -Name fDenyTSConnections -Value 0
    Enable-NetFirewallRule -DisplayGroup 'Remote Desktop'
    Enable-PSRemoting -Force -SkipNetworkProfileCheck | Out-Null
    New-NetFirewallRule -DisplayName 'Allow Plex' -Direction Inbound -Protocol TCP -LocalPort 32400 -Action Allow | Out-Null
}

Step 'Sysinternals PsExec and Autoruns, as admins use them' {
    $si = 'C:\Tools\Sysinternals'
    if (Test-Path "$si\PsExec64.exe") {
        & "$si\PsExec64.exe" -accepteula -nobanner -s cmd.exe /c 'whoami > C:\Tools\psexec-test.txt' 2>&1 | Out-Null
        & "$si\PsExec64.exe" -accepteula -nobanner \\localhost -s ipconfig 2>&1 | Out-Null
    }
    if (Test-Path "$si\autorunsc64.exe") { & "$si\autorunsc64.exe" -accepteula -nobanner -a * -c -h -s -o "$tools\autoruns.csv" 2>&1 | Out-Null }
    if (Test-Path "$si\procdump64.exe") {
        # dump of a crashing app for the vendor, not lsass
        $n = Start-Process notepad.exe -PassThru; Start-Sleep 2
        & "$si\procdump64.exe" -accepteula -ma $n.Id "$tools\notepad.dmp" 2>&1 | Out-Null; $n | Stop-Process -Force
    }
}

Step 'encoded PowerShell and certutil the way installers and admins use them' {
    $cmd = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes('Get-Date; Get-Service Spooler'))
    powershell.exe -NoProfile -EncodedCommand $cmd | Out-Null
    certutil -hashfile 'C:\Windows\System32\notepad.exe' SHA256 | Out-Null
    certutil -encode "$tools\Scripts\backup.ps1" "$tools\backup.b64" | Out-Null
    certutil -urlcache -split -f 'https://www.microsoft.com/favicon.ico' "$tools\favicon.ico" | Out-Null
    bitsadmin /transfer labjob /download /priority normal 'https://www.microsoft.com/robots.txt' "$tools\robots.txt" | Out-Null
}

Step 'maintenance: restore point, vssadmin list, DISM/sfc check, log sizes, windows features' {
    Enable-ComputerRestore -Drive 'C:\'
    Checkpoint-Computer -Description 'Before driver update' -RestorePointType MODIFY_SETTINGS
    vssadmin list shadows | Out-Null
    wevtutil sl Application /ms:67108864
    DISM /Online /Cleanup-Image /CheckHealth | Out-Null
    Get-WindowsOptionalFeature -Online -FeatureName TelnetClient | Out-Null
    Enable-WindowsOptionalFeature -Online -FeatureName TelnetClient -NoRestart | Out-Null
    reg export 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' "$tools\run-backup.reg" /y | Out-Null
}

Step 'Defender: exclusion for a dev folder and a quick scan' {
    New-Item -ItemType Directory -Force 'C:\Dev' | Out-Null
    Add-MpPreference -ExclusionPath 'C:\Dev'
    Start-MpScan -ScanType QuickScan
}

Step 'remove the helpdesk account again' { net user helpdesk /delete | Out-Null }
Write-Output 'done'
