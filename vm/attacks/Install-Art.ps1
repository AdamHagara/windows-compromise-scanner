# Attack-ready state: installs Invoke-AtomicRedTeam + atomics into C:\AtomicRedTeam and
# downloads prerequisites for the techniques in groups.json (needs network).
# Defender stays on; only C:\AtomicRedTeam and the ART temp folder are excluded, so payload
# files are not deleted before they run. Blocked actions still leave Defender events.
param([string]$GroupsFile = 'C:\WCS\attacks\groups.json')
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

Add-MpPreference -ExclusionPath 'C:\AtomicRedTeam', "$env:TEMP\ART", 'C:\Users\Public\ART'
# PowerShell Gallery answered 403 on 2026-12-07, so powershell-yaml comes from its GitHub repo
# (it ships the compiled DLLs in lib/).
$mod = 'C:\Program Files\WindowsPowerShell\Modules\powershell-yaml'
if (-not (Get-Module -ListAvailable powershell-yaml)) {
    $zip = "$env:TEMP\powershell-yaml.zip"
    Invoke-WebRequest 'https://github.com/cloudbase/powershell-yaml/archive/refs/tags/v0.4.12.zip' -OutFile $zip -UseBasicParsing
    Expand-Archive $zip "$env:TEMP\pyaml" -Force
    New-Item -ItemType Directory -Force $mod | Out-Null
    Copy-Item "$env:TEMP\pyaml\powershell-yaml-0.4.12\*" $mod -Recurse -Force
}
Import-Module powershell-yaml -Force

IEX (IWR 'https://raw.githubusercontent.com/redcanaryco/invoke-atomicredteam/master/install-atomicredteam.ps1' -UseBasicParsing)
Install-AtomicRedTeam -getAtomics -Force -InstallPath 'C:\AtomicRedTeam'
Import-Module 'C:\AtomicRedTeam\invoke-atomicredteam\Invoke-AtomicRedTeam.psd1' -Force

$groups = Get-Content $GroupsFile -Raw | ConvertFrom-Json
$all = $groups.PSObject.Properties.Value | ForEach-Object { $_ } | Sort-Object -Unique
foreach ($t in $all) {
    Write-Output "== prereqs $t"
    try { Invoke-AtomicTest $t -GetPrereqs -PathToAtomicsFolder 'C:\AtomicRedTeam\atomics' 2>&1 | Out-String | Write-Output }
    catch { Write-Output "   failed: $($_.Exception.Message)" }
}
Write-Output 'done'
