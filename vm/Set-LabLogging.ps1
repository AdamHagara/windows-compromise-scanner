# Lab VM only: enables the audit and logging settings from guides/windows-vm-sysmon.md
# (sections 6 and 7) and installs Sysmon with the sysmon-modular Balanced config.
# Run as Administrator inside the VM. This script DOES change the system, unlike the collector.
$ErrorActionPreference = 'Stop'
$log = 'C:\Sysmon\setup.log'
New-Item -ItemType Directory -Force C:\Sysmon | Out-Null
Start-Transcript -Path $log -Append | Out-Null

function Run([string]$exe, [string[]]$a) {
    & $exe @a
    if ($LASTEXITCODE -ne 0) { throw "$exe $($a -join ' ') failed with exit code $LASTEXITCODE" }
}

# Unattended setup ignored --time-zone=CET and left Pacific time; use the laptop's zone
Run 'tzutil.exe' @('/s', 'Central Europe Standard Time')

# 6. Audit policy (GUIDs, so this works on any Windows language)
$sub = @{
    '{0CCE922B-69AE-11D9-BED3-505054503030}' = 'both'     # Process Creation
    '{0CCE9215-69AE-11D9-BED3-505054503030}' = 'both'     # Logon
    '{0CCE921B-69AE-11D9-BED3-505054503030}' = 'success'  # Special Logon
    '{0CCE9235-69AE-11D9-BED3-505054503030}' = 'both'     # User Account Management
    '{0CCE9237-69AE-11D9-BED3-505054503030}' = 'success'  # Security Group Management
    '{0CCE9211-69AE-11D9-BED3-505054503030}' = 'success'  # Security System Extension
    '{0CCE9227-69AE-11D9-BED3-505054503030}' = 'both'     # Other Object Access Events
}
foreach ($g in $sub.Keys) {
    $f = if ($sub[$g] -eq 'both') { '/failure:enable' } else { '/failure:disable' }
    Run 'auditpol.exe' @('/set', "/subcategory:$g", '/success:enable', $f)
}
Run 'reg.exe' @('add', 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit', '/v', 'ProcessCreationIncludeCmdLine_Enabled', '/t', 'REG_DWORD', '/d', '1', '/f')
Run 'reg.exe' @('add', 'HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging', '/v', 'EnableScriptBlockLogging', '/t', 'REG_DWORD', '/d', '1', '/f')
Run 'reg.exe' @('add', 'HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging', '/v', 'EnableModuleLogging', '/t', 'REG_DWORD', '/d', '1', '/f')
Run 'reg.exe' @('add', 'HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging\ModuleNames', '/v', '*', '/t', 'REG_SZ', '/d', '*', '/f')
Run 'wevtutil.exe' @('sl', 'Security', '/ms:1073741824')
Run 'wevtutil.exe' @('sl', 'Microsoft-Windows-PowerShell/Operational', '/ms:268435456')
Run 'wevtutil.exe' @('sl', 'System', '/ms:268435456')

# 7. Sysmon
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$ProgressPreference = 'SilentlyContinue'
Set-Location C:\Sysmon
if (-not (Get-Service Sysmon64 -ErrorAction SilentlyContinue)) {
    Invoke-WebRequest https://download.sysinternals.com/files/Sysmon.zip -OutFile Sysmon.zip -UseBasicParsing
    Expand-Archive Sysmon.zip -DestinationPath C:\Sysmon -Force
    Invoke-WebRequest https://github.com/olafhartong/sysmon-modular/releases/latest/download/sysmonconfig.xml -OutFile sysmonconfig.xml -UseBasicParsing
    Run 'C:\Sysmon\Sysmon64.exe' @('-accepteula', '-i', 'C:\Sysmon\sysmonconfig.xml')
}
Run 'wevtutil.exe' @('sl', 'Microsoft-Windows-Sysmon/Operational', '/ms:1073741824')

Get-Service Sysmon64 | Format-List Name, Status
Run 'auditpol.exe' @('/get', '/category:*')
Stop-Transcript | Out-Null
