# Attack-ready state: installs Invoke-AtomicRedTeam + atomics into C:\AtomicRedTeam and
# downloads prerequisites for the techniques in groups.json (needs network).
# Defender stays on; only C:\AtomicRedTeam and the ART temp folder are excluded, so payload
# files are not deleted before they run. Blocked actions still leave Defender events.
param([string]$GroupsFile = 'C:\WCS\attacks\groups.json')
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

Add-MpPreference -ExclusionPath 'C:\AtomicRedTeam', "$env:TEMP\ART", 'C:\Users\Public\ART', "$env:TEMP\artrepo", "$env:TEMP\art.zip"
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

# Not using install-atomicredteam.ps1: it calls Install-Module (PSGallery, NuGet prompt), which
# hangs without a console. Both repositories are fetched as GitHub zips instead.
$art = 'C:\AtomicRedTeam'
New-Item -ItemType Directory -Force $art | Out-Null
if (-not (Test-Path "$art\invoke-atomicredteam\Invoke-AtomicRedTeam.psd1")) {
    Invoke-WebRequest 'https://github.com/redcanaryco/invoke-atomicredteam/archive/refs/heads/master.zip' -OutFile "$env:TEMP\iart.zip" -UseBasicParsing
    Expand-Archive "$env:TEMP\iart.zip" "$env:TEMP\iart" -Force
    Move-Item "$env:TEMP\iart\invoke-atomicredteam-master" "$art\invoke-atomicredteam" -Force
}
if (-not (Test-Path "$art\atomics\T1003")) {
    Invoke-WebRequest 'https://github.com/redcanaryco/atomic-red-team/archive/refs/heads/master.zip' -OutFile "$env:TEMP\art.zip" -UseBasicParsing
    Expand-Archive "$env:TEMP\art.zip" "$env:TEMP\artrepo" -Force
    Move-Item "$env:TEMP\artrepo\atomic-red-team-master\atomics" "$art\atomics" -Force
    Remove-Item "$env:TEMP\artrepo", "$env:TEMP\art.zip" -Recurse -Force
}
Import-Module 'C:\AtomicRedTeam\invoke-atomicredteam\Invoke-AtomicRedTeam.psd1' -Force

$groups = Get-Content $GroupsFile -Raw | ConvertFrom-Json
$all = $groups.PSObject.Properties.Value | ForEach-Object { $_ } | Sort-Object -Unique
foreach ($t in $all) {
    Write-Output "== prereqs $t"
    # in a job with a time limit: some prerequisite steps prompt (e.g. Install-Module) and would hang
    $job = Start-Job -ArgumentList $t -ScriptBlock {
        param($t)
        Import-Module 'C:\AtomicRedTeam\invoke-atomicredteam\Invoke-AtomicRedTeam.psd1' -Force
        Invoke-AtomicTest $t -GetPrereqs -PathToAtomicsFolder 'C:\AtomicRedTeam\atomics' 2>&1 | Out-String
    }
    if (Wait-Job $job -Timeout 300) { Receive-Job $job | Write-Output } else { Write-Output '   timed out after 300 s'; Stop-Job $job }
    Remove-Job $job -Force
}
Write-Output 'done'
