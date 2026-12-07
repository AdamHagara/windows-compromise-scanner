<#
.SYNOPSIS
    Windows Compromise Scanner - artifact collector (read-only).

.DESCRIPTION
    Gathers the traces the Python analyzer needs from a Windows computer:
      - event logs (EVTX): Security, System, Application, PowerShell, Sysmon and others
      - persistence: Run keys and other autostart locations in the registry, Startup folders,
        scheduled tasks, services, drivers, WMI subscriptions
      - traces of executed programs: Prefetch, Amcache.hve
      - context: system info, audit and logging settings, local accounts
    Saves everything into one folder and packs it into a ZIP file with a manifest (SHA256 of every file).

    The script changes nothing on the system: it doesn't change settings, doesn't enable logging,
    doesn't delete logs and doesn't load other users' registry hives. It writes only to the output folder.
    The only exception is the -UseVss switch (see below), which must be enabled manually.

.PARAMETER OutputPath
    Where to save the result. Defaults to a WCS_Output folder next to the script.
    Recommendation: a USB drive or a shared folder, not the system disk of the examined PC.

.PARAMETER Days
    If greater than 0, exports only events from the last N days from the event logs.
    Default 0 = full logs.

.PARAMETER ExtraLogs
    Additional event log names to export, e.g. 'Microsoft-Windows-Bits-Client/Operational'.

.PARAMETER UseVss
    Amcache.hve is locked by the system. If it can't be read directly, this switch
    copies it via esentutl /vss. That creates a temporary shadow copy of the disk (VSS) and
    deletes it after copying. It is the only step that briefly touches the system,
    so it is off by default.

.PARAMETER NoFileInfo
    Don't compute SHA256 or check the digital signature of executables
    referenced by services, tasks and Run keys. Speeds up collection.

.PARAMETER NoZip
    Don't create a ZIP, leave only the folder.

.EXAMPLE
    powershell.exe -ExecutionPolicy Bypass -File .\Invoke-WcsCollection.ps1 -OutputPath E:\
#>
[CmdletBinding()]
param(
    [string]$OutputPath,
    [int]$Days = 0,
    [string[]]$ExtraLogs = @(),
    [switch]$UseVss,
    [switch]$NoFileInfo,
    [switch]$NoZip
)

$ErrorActionPreference = 'Stop'
$CollectorVersion = '0.1.0'
$StartTime = [DateTime]::UtcNow

# ---------------------------------------------------------------------------
# Helper functions
# ---------------------------------------------------------------------------

function ConvertTo-IsoTime {
    param($Value)
    if ($null -eq $Value) { return $null }
    try {
        $dt = [DateTime]$Value
        if ($dt -eq [DateTime]::MinValue) { return $null }
        return $dt.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ', [Globalization.CultureInfo]::InvariantCulture)
    } catch { return "$Value" }
}

function Write-Log {
    param([string]$Message, [string]$Level = 'INFO')
    $line = '{0} [{1}] {2}' -f ([DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)), $Level, $Message
    switch ($Level) {
        'WARN'  { Write-Host $line -ForegroundColor Yellow }
        'ERROR' { Write-Host $line -ForegroundColor Red }
        default { Write-Host $line }
    }
    if ($script:LogFile) {
        [IO.File]::AppendAllText($script:LogFile, $line + [Environment]::NewLine, $script:Utf8)
    }
}

function Add-Warning {
    param([string]$Step, [string]$Message)
    $script:Warnings.Add([pscustomobject]@{ Step = $Step; Message = $Message }) | Out-Null
    Write-Log "$Step : $Message" 'WARN'
}

function Invoke-Step {
    param([string]$Name, [scriptblock]$Action)
    $sw = [Diagnostics.Stopwatch]::StartNew()
    Write-Log "=== $Name"
    $status = 'ok'; $msg = $null
    try {
        $script:CurrentStep = $Name
        & $Action
    } catch {
        $status = 'error'
        $msg = $_.Exception.Message
        Write-Log "$Name failed: $msg" 'ERROR'
    }
    $sw.Stop()
    $script:Steps.Add([pscustomobject]@{
        Name            = $Name
        Status          = $status
        DurationSeconds = [math]::Round($sw.Elapsed.TotalSeconds, 2)
        Error           = $msg
    }) | Out-Null
}

function Save-Json {
    param($InputObject, [string]$RelativePath)
    $full = Join-Path $script:Root $RelativePath
    $dir = Split-Path $full -Parent
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    $json = ConvertTo-Json -InputObject $InputObject -Depth 10
    if ($null -eq $json) { $json = '[]' }
    [IO.File]::WriteAllText($full, $json, $script:Utf8)
}

# Runs an external program (wevtutil, auditpol, esentutl). With ErrorActionPreference=Stop,
# Windows PowerShell 5.1 would stop the script on any stderr output, hence Continue here.
function Invoke-Native {
    param([string]$Exe, [string[]]$Arguments)
    $ErrorActionPreference = 'Continue'
    $out = @(& $Exe @Arguments 2>&1 | ForEach-Object { "$_" })
    return [pscustomobject]@{ ExitCode = $LASTEXITCODE; Output = $out }
}

function New-Dir {
    param([string]$RelativePath)
    $p = Join-Path $script:Root $RelativePath
    New-Item -ItemType Directory -Path $p -Force | Out-Null
    return $p
}

# Extracts the path of the executed file from a command line (e.g. a service's ImagePath).
function Resolve-CommandPath {
    param([string]$CommandLine, [string]$ProfilePath)
    if ([string]::IsNullOrWhiteSpace($CommandLine)) { return $null }
    try {
        $c = $CommandLine.Trim()
        # Per-user variables must point to the profile of the account the item runs as,
        # not to the profile of whoever runs the collector.
        if ($ProfilePath) {
            $c = $c -replace '(?i)%LOCALAPPDATA%', (Join-Path $ProfilePath 'AppData\Local').Replace('$', '$$')
            $c = $c -replace '(?i)%APPDATA%', (Join-Path $ProfilePath 'AppData\Roaming').Replace('$', '$$')
            $c = $c -replace '(?i)%USERPROFILE%', $ProfilePath.Replace('$', '$$')
        }
        $c = [Environment]::ExpandEnvironmentVariables($c)
        if ($c.StartsWith('"')) {
            $end = $c.IndexOf('"', 1)
            if ($end -gt 1) { $c = $c.Substring(1, $end - 1) } else { $c = $c.Trim('"') }
        } else {
            $m = [regex]::Match($c, '^(.+?\.(exe|dll|sys|bat|cmd|ps1|vbs|vbe|js|jse|wsf|hta|com|scr|cpl|msc))(?=\s|,|$)', 'IgnoreCase')
            if ($m.Success) { $c = $m.Groups[1].Value } else { $c = ($c -split '\s+')[0] }
        }
        if ($c -match '^\\SystemRoot\\')      { $c = $env:SystemRoot + $c.Substring(11) }
        elseif ($c -match '^\\\?\?\\')        { $c = $c.Substring(4) }
        elseif ($c -match '^(?i)system32\\')  { $c = Join-Path $env:SystemRoot $c }
        if (-not [IO.Path]::IsPathRooted($c)) {
            $cmd = Get-Command -Name $c -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($cmd) { $c = $cmd.Path }
        }
        return $c
    } catch { return $null }
}

# File hash, signature and timestamps (cached, so the same file isn't processed more than once).
function Get-FileFacts {
    param([string]$Path)
    if ($NoFileInfo -or [string]::IsNullOrWhiteSpace($Path)) { return $null }
    $key = $Path.ToLowerInvariant()
    if ($script:FileCache.ContainsKey($key)) { return $script:FileCache[$key] }
    $r = [ordered]@{ Path = $Path; Exists = $false }
    # A bare name such as 'autocheck' or 'msv1_0' is not a file path; checking it
    # would test a file in the current directory instead.
    if (-not [IO.Path]::IsPathRooted($Path)) {
        $r.Resolved = $false
        $script:FileCache[$key] = $r
        return $r
    }
    try {
        if (Test-Path -LiteralPath $Path -PathType Leaf) {
            $fi = Get-Item -LiteralPath $Path -Force
            $r.Exists   = $true
            $r.Size     = $fi.Length
            $r.Created  = ConvertTo-IsoTime $fi.CreationTimeUtc
            $r.Modified = ConvertTo-IsoTime $fi.LastWriteTimeUtc
            try { $r.Sha256 = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash } catch { $r.Sha256 = $null; $r.HashError = $_.Exception.Message }
            try {
                $sig = Get-AuthenticodeSignature -LiteralPath $Path
                $r.SignatureStatus = "$($sig.Status)"
                $r.Signer = if ($sig.SignerCertificate) { $sig.SignerCertificate.Subject } else { $null }
            } catch { $r.SignatureStatus = 'Error' }
            $vi = $fi.VersionInfo
            if ($vi) {
                $r.CompanyName      = $vi.CompanyName
                $r.ProductName      = $vi.ProductName
                $r.OriginalFilename = $vi.OriginalFilename
            }
        }
    } catch { $r.Error = $_.Exception.Message }
    $script:FileCache[$key] = $r
    return $r
}

# Values of one registry key as a list of records.
function Get-RegistryValues {
    param([string]$Path, [string]$Category, [string]$Hive, [string[]]$OnlyNames)
    $out = @()
    # comma before $out: an empty array is not returned as $null
    if (-not (Test-Path -LiteralPath $Path)) { return ,$out }
    $key = Get-Item -LiteralPath $Path -ErrorAction Stop
    foreach ($name in $key.GetValueNames()) {
        if ($OnlyNames -and ($OnlyNames -notcontains $name)) { continue }
        $value = $key.GetValue($name, $null, 'DoNotExpandEnvironmentNames')
        $kind = "$($key.GetValueKind($name))"
        if ($value -is [byte[]]) { $value = [Convert]::ToBase64String($value) }
        elseif ($value -is [string[]]) { $value = ($value -join "`n") }
        else { $value = "$value" }
        $target = $null
        if ($kind -in @('String', 'ExpandString', 'MultiString') -and $value) {
            $target = Get-FileFacts (Resolve-CommandPath $value)
        }
        $out += [pscustomobject]@{
            Category  = $Category
            Hive      = $Hive
            Key       = ($Path -replace '^.*Registry::', '' -replace '^HKLM:\\', 'HKEY_LOCAL_MACHINE\')
            ValueName = $(if ($name -eq '') { '(Default)' } else { $name })
            ValueType = $kind
            ValueData = $value
            Target    = $target
        }
    }
    return ,$out
}

function ConvertFrom-CimObject {
    param($Obj)
    $h = [ordered]@{ CimClass = $Obj.CimClass.CimClassName }
    foreach ($p in $Obj.CimInstanceProperties) {
        $v = $p.Value
        if ($v -is [DateTime]) { $v = ConvertTo-IsoTime $v }
        elseif ($v -is [byte[]]) {
            if ($p.Name -eq 'CreatorSID') {
                try { $v = (New-Object Security.Principal.SecurityIdentifier($v, 0)).Value } catch { $v = [Convert]::ToBase64String($v) }
            } else { $v = [Convert]::ToBase64String($v) }
        }
        elseif ($v -is [Microsoft.Management.Infrastructure.CimInstance]) { $v = $v.ToString() }
        $h[$p.Name] = $v
    }
    return [pscustomobject]$h
}

# ---------------------------------------------------------------------------
# Setup
# ---------------------------------------------------------------------------

$script:Utf8      = New-Object Text.UTF8Encoding($false)
$script:Steps     = New-Object Collections.ArrayList
$script:Warnings  = New-Object Collections.ArrayList
$script:FileCache = @{}
$script:LogFile   = $null

if ([string]::IsNullOrWhiteSpace($OutputPath)) {
    $base = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
    $OutputPath = Join-Path $base 'WCS_Output'
}
$hostName = $env:COMPUTERNAME
$stamp = $StartTime.ToString('yyyyMMddTHHmmssZ', [Globalization.CultureInfo]::InvariantCulture)
$script:Root = Join-Path $OutputPath ("WCS_{0}_{1}" -f $hostName, $stamp)
New-Item -ItemType Directory -Path $script:Root -Force | Out-Null
# absolute path: .NET methods don't know PowerShell's current directory
$script:Root = (Resolve-Path -LiteralPath $script:Root).ProviderPath
$script:LogFile = Join-Path $script:Root 'collection.log'

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)

Write-Log "Windows Compromise Scanner - collector $CollectorVersion"
Write-Log "Output: $script:Root"
if (-not $isAdmin) {
    Add-Warning 'start' 'The script is not running as Administrator. The Security log, Prefetch, Amcache and some tasks will not be available. Start PowerShell with "Run as administrator".'
}

# ---------------------------------------------------------------------------
# 1. System and context
# ---------------------------------------------------------------------------

Invoke-Step 'system_info' {
    $os = Get-CimInstance Win32_OperatingSystem
    $cs = Get-CimInstance Win32_ComputerSystem
    $sysmonSvc = Get-CimInstance Win32_Service -Filter "Name='Sysmon' OR Name='Sysmon64'" -ErrorAction SilentlyContinue
    $info = [ordered]@{
        Hostname          = $hostName
        Domain            = $cs.Domain
        PartOfDomain      = $cs.PartOfDomain
        OsCaption         = $os.Caption
        OsVersion         = $os.Version
        OsBuild           = $os.BuildNumber
        OsArchitecture    = $os.OSArchitecture
        OsLanguage        = $os.OSLanguage
        InstallDate       = ConvertTo-IsoTime $os.InstallDate
        LastBootUpTime    = ConvertTo-IsoTime $os.LastBootUpTime
        LocalTimeNow      = (Get-Date).ToString('o')
        TimeZoneId        = [TimeZoneInfo]::Local.Id
        UtcOffsetMinutes  = [TimeZoneInfo]::Local.GetUtcOffset((Get-Date)).TotalMinutes
        CollectedBy       = [Security.Principal.WindowsIdentity]::GetCurrent().Name
        IsAdmin           = $isAdmin
        PowerShellVersion = $PSVersionTable.PSVersion.ToString()
        SysmonInstalled   = [bool]$sysmonSvc
        SysmonService     = $(if ($sysmonSvc) { @($sysmonSvc)[0].Name } else { $null })
        SysmonState       = $(if ($sysmonSvc) { "$(@($sysmonSvc)[0].State)" } else { $null })
    }
    Save-Json $info 'system_info.json'
}

# Without this the analyzer can't tell "nothing happened" from "nothing was logged".
Invoke-Step 'logging_config' {
    $cfg = [ordered]@{}

    $p = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'
    $cfg.ProcessCreationIncludeCmdLine = (Get-ItemProperty -LiteralPath $p -Name ProcessCreationIncludeCmdLine_Enabled -ErrorAction SilentlyContinue).ProcessCreationIncludeCmdLine_Enabled

    $ps = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell'
    $cfg.PsScriptBlockLogging = (Get-ItemProperty -LiteralPath "$ps\ScriptBlockLogging" -Name EnableScriptBlockLogging -ErrorAction SilentlyContinue).EnableScriptBlockLogging
    $cfg.PsModuleLogging      = (Get-ItemProperty -LiteralPath "$ps\ModuleLogging" -Name EnableModuleLogging -ErrorAction SilentlyContinue).EnableModuleLogging
    $cfg.PsTranscription      = (Get-ItemProperty -LiteralPath "$ps\Transcription" -Name EnableTranscripting -ErrorAction SilentlyContinue).EnableTranscripting

    $pf = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters'
    $cfg.EnablePrefetcher = (Get-ItemProperty -LiteralPath $pf -Name EnablePrefetcher -ErrorAction SilentlyContinue).EnablePrefetcher

    Save-Json $cfg 'context/logging_config.json'

    # auditpol /r returns CSV with subcategory GUIDs, so the Windows language doesn't matter
    if ($isAdmin) {
        $r = Invoke-Native 'auditpol.exe' @('/get', '/category:*', '/r')
        if ($r.ExitCode -eq 0) {
            [IO.File]::WriteAllText((Join-Path $script:Root 'context/auditpol.csv'), (@($r.Output | Where-Object { $_.Trim() }) -join "`r`n"), $script:Utf8)
        } else {
            Add-Warning 'logging_config' "auditpol failed: $($r.Output -join ' ')"
        }
    }
}

Invoke-Step 'local_accounts' {
    $users = @(Get-LocalUser | ForEach-Object {
        [pscustomobject]@{
            Name            = $_.Name
            Sid             = $_.SID.Value
            Enabled         = $_.Enabled
            Description     = $_.Description
            LastLogon       = ConvertTo-IsoTime $_.LastLogon
            PasswordLastSet = ConvertTo-IsoTime $_.PasswordLastSet
            AccountExpires  = ConvertTo-IsoTime $_.AccountExpires
        }
    })
    Save-Json $users 'context/local_users.json'

    $admins = @()
    try {
        $grp = Get-LocalGroup -SID 'S-1-5-32-544'
        $admins = @(Get-LocalGroupMember -Group $grp | ForEach-Object {
            [pscustomobject]@{ Name = $_.Name; Sid = "$($_.SID)"; ObjectClass = $_.ObjectClass; Source = "$($_.PrincipalSource)" }
        })
    } catch {
        Add-Warning 'local_accounts' "Could not read members of the Administrators group: $($_.Exception.Message)"
    }
    Save-Json $admins 'context/local_admins.json'
}

# ---------------------------------------------------------------------------
# 2. Event logs
# ---------------------------------------------------------------------------

Invoke-Step 'event_logs' {
    $dir = New-Dir 'eventlogs'
    $logs = @(
        'Security'
        'System'
        'Application'
        'Microsoft-Windows-PowerShell/Operational'
        'Windows PowerShell'
        'Microsoft-Windows-Sysmon/Operational'
        'Microsoft-Windows-TaskScheduler/Operational'
        'Microsoft-Windows-WMI-Activity/Operational'
        'Microsoft-Windows-Windows Defender/Operational'
        'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational'
        'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational'
        'Microsoft-Windows-Bits-Client/Operational'
    ) + $ExtraLogs

    # list of existing logs (doesn't require administrator rights)
    $existing = @{}
    foreach ($n in [Diagnostics.Eventing.Reader.EventLogSession]::GlobalSession.GetLogNames()) { $existing[$n.ToLowerInvariant()] = $true }

    $index = @()
    foreach ($name in ($logs | Select-Object -Unique)) {
        $entry = [ordered]@{ LogName = $name; File = $null; Status = $null }
        if (-not $existing.ContainsKey($name.ToLowerInvariant())) {
            $entry.Status = 'not_present'
            $index += [pscustomobject]$entry
            Write-Log "  $name : not present on this PC"
            continue
        }
        $meta = $null
        try { $meta = Get-WinEvent -ListLog $name -ErrorAction Stop }
        catch {
            $entry.Status = 'access_denied'
            $entry.Error = $_.Exception.Message
            $index += [pscustomobject]$entry
            Add-Warning 'event_logs' "$name : $($entry.Error)"
            continue
        }
        $entry.IsEnabled      = $meta.IsEnabled
        $entry.RecordCount    = $meta.RecordCount
        $entry.MaxSizeBytes   = $meta.MaximumSizeInBytes
        $entry.FileSizeBytes  = $meta.FileSize
        $entry.LastWriteTime  = ConvertTo-IsoTime $meta.LastWriteTime
        $entry.LogMode        = "$($meta.LogMode)"

        $fileName = ($name -replace '[\\/:*?"<>| ]', '_') + '.evtx'
        $dest = Join-Path $dir $fileName
        $wargs = @('epl', $name, $dest, '/ow:true')
        if ($Days -gt 0) {
            $ms = [int64]$Days * 86400000
            $wargs += "/q:*[System[TimeCreated[timediff(@SystemTime) <= $ms]]]"
        }
        $r = Invoke-Native 'wevtutil.exe' $wargs
        if ($r.ExitCode -eq 0) {
            $entry.File = "eventlogs/$fileName"
            $entry.Status = 'exported'
            $count = if ($null -eq $meta.RecordCount) { 0 } else { $meta.RecordCount }
            Write-Log "  $name : OK ($count records)"
        } else {
            $entry.Status = 'error'
            $entry.Error = ($r.Output -join ' ')
            Add-Warning 'event_logs' "$name : $($entry.Error)"
        }
        if (-not $meta.IsEnabled) {
            Add-Warning 'event_logs' "$name is disabled, new events are not written to it."
        }
        $index += [pscustomobject]$entry
    }
    Save-Json $index 'eventlogs/index.json'
}

# ---------------------------------------------------------------------------
# 3. Persistence
# ---------------------------------------------------------------------------

Invoke-Step 'registry_autoruns' {
    $runSubKeys = @(
        'Software\Microsoft\Windows\CurrentVersion\Run'
        'Software\Microsoft\Windows\CurrentVersion\RunOnce'
        'Software\Microsoft\Windows\CurrentVersion\RunOnceEx'
        'Software\Microsoft\Windows\CurrentVersion\RunServices'
        'Software\Microsoft\Windows\CurrentVersion\RunServicesOnce'
        'Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run'
        'Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'
        'Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce'
        'Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run'
    )

    # HKLM + all loaded profiles in HKEY_USERS (logged-on users and system accounts).
    # Profiles of users who aren't logged on are not loaded; that would modify the system.
    $hives = @(@{ Name = 'HKLM'; Root = 'Registry::HKEY_LOCAL_MACHINE' })
    Get-ChildItem -LiteralPath 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue |
        Where-Object { $_.PSChildName -notlike '*_Classes' } |
        ForEach-Object { $hives += @{ Name = "HKU\$($_.PSChildName)"; Root = "Registry::HKEY_USERS\$($_.PSChildName)" } }

    $items = @()
    foreach ($h in $hives) {
        foreach ($sub in $runSubKeys) {
            try { $items += Get-RegistryValues -Path "$($h.Root)\$sub" -Category 'run_key' -Hive $h.Name }
            catch { Add-Warning 'registry_autoruns' "$($h.Name)\$sub : $($_.Exception.Message)" }
        }
        # Winlogon and Windows keys under the user too
        try {
            $items += Get-RegistryValues -Path "$($h.Root)\Software\Microsoft\Windows NT\CurrentVersion\Winlogon" -Category 'winlogon' -Hive $h.Name -OnlyNames @('Userinit', 'Shell', 'Taskman', 'AppSetup')
            $items += Get-RegistryValues -Path "$($h.Root)\Software\Microsoft\Windows NT\CurrentVersion\Windows" -Category 'appinit_load' -Hive $h.Name -OnlyNames @('AppInit_DLLs', 'LoadAppInit_DLLs', 'Load', 'Run')
        } catch { Add-Warning 'registry_autoruns' "$($h.Name) winlogon: $($_.Exception.Message)" }
    }

    try {
        $items += Get-RegistryValues -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Category 'boot_execute' -Hive 'HKLM' -OnlyNames @('BootExecute')
        $items += Get-RegistryValues -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Category 'lsa_packages' -Hive 'HKLM' -OnlyNames @('Authentication Packages', 'Security Packages', 'Notification Packages')
        $items += Get-RegistryValues -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -Category 'winlogon' -Hive 'HKLM' -OnlyNames @('Userinit', 'Shell', 'Taskman', 'AppSetup')
        $items += Get-RegistryValues -Path 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows' -Category 'appinit_load' -Hive 'HKLM' -OnlyNames @('AppInit_DLLs', 'LoadAppInit_DLLs')
    } catch { Add-Warning 'registry_autoruns' $_.Exception.Message }

    # Image File Execution Options: Debugger and GlobalFlag (sticky keys, silent process exit)
    foreach ($ifeo in @('HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options',
                        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options')) {
        if (-not (Test-Path -LiteralPath $ifeo)) { continue }
        Get-ChildItem -LiteralPath $ifeo -ErrorAction SilentlyContinue | ForEach-Object {
            try { $items += Get-RegistryValues -Path $_.PSPath -Category 'ifeo' -Hive 'HKLM' -OnlyNames @('Debugger', 'GlobalFlag', 'VerifierDlls') }
            catch { }
        }
    }
    $spe = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit'
    if (Test-Path -LiteralPath $spe) {
        Get-ChildItem -LiteralPath $spe -ErrorAction SilentlyContinue | ForEach-Object {
            try { $items += Get-RegistryValues -Path $_.PSPath -Category 'silent_process_exit' -Hive 'HKLM' -OnlyNames @('MonitorProcess', 'ReportingMode') }
            catch { }
        }
    }

    Save-Json @($items) 'persistence/registry_autoruns.json'
    Write-Log "  records: $($items.Count)"
}

Invoke-Step 'startup_folders' {
    $folders = @(Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\StartUp')
    $usersRoot = Split-Path $env:PUBLIC -Parent
    Get-ChildItem -LiteralPath $usersRoot -Directory -Force -ErrorAction SilentlyContinue | ForEach-Object {
        $folders += Join-Path $_.FullName 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup'
    }
    $shell = $null
    try { $shell = New-Object -ComObject WScript.Shell } catch { }

    $items = @()
    foreach ($f in $folders) {
        if (-not (Test-Path -LiteralPath $f)) { continue }
        Get-ChildItem -LiteralPath $f -File -Force -ErrorAction SilentlyContinue | ForEach-Object {
            $lnkTarget = $null; $lnkArgs = $null
            if ($_.Extension -eq '.lnk' -and $shell) {
                try { $sc = $shell.CreateShortcut($_.FullName); $lnkTarget = $sc.TargetPath; $lnkArgs = $sc.Arguments } catch { }
            }
            $items += [pscustomobject]@{
                Folder        = $f
                File          = $_.Name
                FileInfo      = Get-FileFacts $_.FullName
                LnkTarget     = $lnkTarget
                LnkArguments  = $lnkArgs
                LnkTargetInfo = $(if ($lnkTarget) { Get-FileFacts $lnkTarget } else { $null })
            }
        }
    }
    Save-Json @($items) 'persistence/startup_folders.json'
    Write-Log "  files: $($items.Count)"
}

Invoke-Step 'scheduled_tasks' {
    # Profile folders by SID, so %LOCALAPPDATA% etc. in a task resolve for the task's own account
    $profiles = @{}
    try { Get-CimInstance Win32_UserProfile | ForEach-Object { $profiles[$_.SID] = $_.LocalPath } } catch { }
    $sidCache = @{}

    $items = @()
    foreach ($t in @(Get-ScheduledTask)) {
        $info = $null
        try { $info = $t | Get-ScheduledTaskInfo -ErrorAction Stop } catch { }
        $profilePath = $null
        $uid = $t.Principal.UserId
        if ($uid) {
            if (-not $sidCache.ContainsKey($uid)) {
                $sid = $null
                if ($uid -match '^S-1-') { $sid = $uid }
                else { try { $sid = (New-Object Security.Principal.NTAccount($uid)).Translate([Security.Principal.SecurityIdentifier]).Value } catch { } }
                $sidCache[$uid] = $sid
            }
            if ($sidCache[$uid] -and $profiles.ContainsKey($sidCache[$uid])) { $profilePath = $profiles[$sidCache[$uid]] }
        }
        $actions = @($t.Actions | ForEach-Object {
            $exe = $_.Execute
            [pscustomobject]@{
                Type             = $_.CimClass.CimClassName
                Execute          = $exe
                Arguments        = $_.Arguments
                WorkingDirectory = $_.WorkingDirectory
                ClassId          = $_.ClassId
                Data             = $_.Data
                TargetInfo       = $(if ($exe) { Get-FileFacts (Resolve-CommandPath $exe $profilePath) } else { $null })
            }
        })
        $triggers = @($t.Triggers | ForEach-Object {
            [pscustomobject]@{
                Type          = $_.CimClass.CimClassName
                Enabled       = $_.Enabled
                StartBoundary = $_.StartBoundary
                EndBoundary   = $_.EndBoundary
                Interval      = $(if ($_.Repetition) { $_.Repetition.Interval } else { $null })
                UserId        = $_.UserId
                Delay         = $_.Delay
            }
        })
        $items += [pscustomobject]@{
            TaskPath       = $t.TaskPath
            TaskName       = $t.TaskName
            State          = "$($t.State)"
            Author         = $t.Author
            Description    = $t.Description
            RegistrationDate = $t.Date
            Source         = $t.Source
            Hidden         = $(if ($t.Settings) { $t.Settings.Hidden } else { $null })
            UserId         = $t.Principal.UserId
            UserProfile    = $profilePath
            GroupId        = $t.Principal.GroupId
            RunLevel       = "$($t.Principal.RunLevel)"
            LogonType      = "$($t.Principal.LogonType)"
            Actions        = $actions
            Triggers       = $triggers
            LastRunTime    = $(if ($info) { ConvertTo-IsoTime $info.LastRunTime } else { $null })
            NextRunTime    = $(if ($info) { ConvertTo-IsoTime $info.NextRunTime } else { $null })
            LastTaskResult = $(if ($info) { $info.LastTaskResult } else { $null })
        }
    }
    Save-Json @($items) 'persistence/scheduled_tasks.json'
    Write-Log "  tasks: $($items.Count)"

    # Raw XML task definitions (they also contain what Get-ScheduledTask doesn't show)
    $src = Join-Path $env:SystemRoot 'System32\Tasks'
    $dst = New-Dir 'persistence/tasks_xml'
    $copied = 0; $failed = 0
    Get-ChildItem -LiteralPath $src -Recurse -File -Force -ErrorAction SilentlyContinue | ForEach-Object {
        $rel = $_.FullName.Substring($src.Length).TrimStart('\')
        $target = Join-Path $dst $rel
        $tdir = Split-Path $target -Parent
        if (-not (Test-Path -LiteralPath $tdir)) { New-Item -ItemType Directory -Path $tdir -Force | Out-Null }
        try { Copy-Item -LiteralPath $_.FullName -Destination $target -Force; $copied++ } catch { $failed++ }
    }
    Write-Log "  XML copied: $copied, inaccessible: $failed"
    if ($failed -gt 0) { Add-Warning 'scheduled_tasks' "$failed task XML files could not be read (missing administrator rights?)." }
}

Invoke-Step 'services' {
    $items = @()
    foreach ($s in @(Get-CimInstance Win32_Service)) {
        $serviceDll = $null
        try {
            $serviceDll = (Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$($s.Name)\Parameters" -Name ServiceDll -ErrorAction Stop).ServiceDll
        } catch { }
        $items += [pscustomobject]@{
            Name           = $s.Name
            DisplayName    = $s.DisplayName
            Description    = $s.Description
            State          = $s.State
            StartMode      = $s.StartMode
            ServiceType    = $s.ServiceType
            PathName       = $s.PathName
            StartName      = $s.StartName
            ProcessId      = $s.ProcessId
            ServiceDll     = $serviceDll
            ImageInfo      = Get-FileFacts (Resolve-CommandPath $s.PathName)
            ServiceDllInfo = $(if ($serviceDll) { Get-FileFacts (Resolve-CommandPath $serviceDll) } else { $null })
        }
    }
    Save-Json @($items) 'persistence/services.json'
    Write-Log "  services: $($items.Count)"

    $drivers = @(Get-CimInstance Win32_SystemDriver | ForEach-Object {
        [pscustomobject]@{
            Name        = $_.Name
            DisplayName = $_.DisplayName
            State       = $_.State
            StartMode   = $_.StartMode
            PathName    = $_.PathName
            ImageInfo   = Get-FileFacts (Resolve-CommandPath $_.PathName)
        }
    })
    Save-Json $drivers 'persistence/drivers.json'
    Write-Log "  drivers: $($drivers.Count)"
}

Invoke-Step 'wmi_subscriptions' {
    $result = [ordered]@{}
    foreach ($cls in @('__EventFilter', '__EventConsumer', '__FilterToConsumerBinding')) {
        try {
            $result[$cls] = @(Get-CimInstance -Namespace 'root/subscription' -ClassName $cls -ErrorAction Stop |
                ForEach-Object { ConvertFrom-CimObject $_ })
        } catch {
            $result[$cls] = @()
            Add-Warning 'wmi_subscriptions' "$cls : $($_.Exception.Message)"
        }
    }
    Save-Json $result 'persistence/wmi_subscriptions.json'
    Write-Log ("  filters: {0}, consumers: {1}, bindings: {2}" -f $result['__EventFilter'].Count, $result['__EventConsumer'].Count, $result['__FilterToConsumerBinding'].Count)
}

# ---------------------------------------------------------------------------
# 4. Traces of executed programs
# ---------------------------------------------------------------------------

Invoke-Step 'prefetch' {
    $src = Join-Path $env:SystemRoot 'Prefetch'
    $dst = New-Dir 'execution/prefetch'
    $index = @()
    $files = @(Get-ChildItem -LiteralPath $src -Filter '*.pf' -File -Force -ErrorAction Stop)
    foreach ($f in $files) {
        $entry = [ordered]@{
            File     = $f.Name
            Size     = $f.Length
            Created  = ConvertTo-IsoTime $f.CreationTimeUtc
            Modified = ConvertTo-IsoTime $f.LastWriteTimeUtc
            Copied   = $false
        }
        try {
            Copy-Item -LiteralPath $f.FullName -Destination (Join-Path $dst $f.Name) -Force
            $entry.Copied = $true
        } catch { $entry.Error = $_.Exception.Message }
        $index += [pscustomobject]$entry
    }
    # The copy has new timestamps, so the original file timestamps are saved separately
    Save-Json @($index) 'execution/prefetch_index.json'
    Write-Log "  .pf files: $($files.Count)"
    if ($files.Count -eq 0) { Add-Warning 'prefetch' 'The Prefetch folder is empty. Prefetch may be disabled (see EnablePrefetcher in context/logging_config.json).' }
}

Invoke-Step 'amcache' {
    $srcDir = Join-Path $env:SystemRoot 'appcompat\Programs'
    $dst = New-Dir 'execution/amcache'
    $names = @('Amcache.hve', 'Amcache.hve.LOG1', 'Amcache.hve.LOG2')
    $status = [ordered]@{ Method = $null; Files = @() }

    # Attempt 1: direct shared read (no change to the system)
    $allOk = $true
    foreach ($n in $names) {
        $s = Join-Path $srcDir $n
        if (-not (Test-Path -LiteralPath $s)) { continue }
        $inStream = $null; $outStream = $null
        try {
            $inStream  = [IO.File]::Open($s, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]'ReadWrite, Delete')
            $outStream = [IO.File]::Create((Join-Path $dst $n))
            $inStream.CopyTo($outStream)
            $status.Files += $n
        } catch {
            $allOk = $false
            Write-Log "  $n cannot be read directly: $($_.Exception.Message)"
        } finally {
            if ($inStream)  { $inStream.Dispose() }
            if ($outStream) { $outStream.Dispose() }
        }
    }
    if ($allOk -and $status.Files.Count -gt 0) {
        $status.Method = 'direct_read'
    } elseif ($UseVss) {
        # Attempt 2: esentutl via a temporary shadow copy (VSS), which esentutl deletes afterwards
        $status.Method = 'esentutl_vss'
        $status.Files = @()
        foreach ($n in $names) {
            $s = Join-Path $srcDir $n
            if (-not (Test-Path -LiteralPath $s)) { continue }
            $d = Join-Path $dst $n
            if (Test-Path -LiteralPath $d) { Remove-Item -LiteralPath $d -Force }
            $r = Invoke-Native 'esentutl.exe' @('/y', $s, '/vss', '/d', $d)
            if ($r.ExitCode -eq 0) { $status.Files += $n }
            else { Add-Warning 'amcache' "esentutl $n : $($r.Output -join ' ')" }
        }
    } else {
        $status.Method = 'failed'
        Add-Warning 'amcache' 'Amcache.hve is locked. Run again with the -UseVss switch (creates a temporary shadow copy of the disk and deletes it after copying).'
    }
    Save-Json $status 'execution/amcache_status.json'
}

# ---------------------------------------------------------------------------
# 5. Manifest and package
# ---------------------------------------------------------------------------

$EndTime = [DateTime]::UtcNow
$errors = @($script:Steps | Where-Object { $_.Status -ne 'ok' }).Count
Write-Log ("Collection finished in {0:N0} s. Steps: {1}, errors: {2}, warnings: {3}" -f ($EndTime - $StartTime).TotalSeconds, $script:Steps.Count, $errors, $script:Warnings.Count)
Write-Log "=== manifest"
# From here on, log only to the console: collection.log must not change after its hash goes into the manifest.
$script:LogFile = $null
$fileList = @(Get-ChildItem -LiteralPath $script:Root -Recurse -File -Force | Where-Object { $_.Name -ne 'manifest.json' } | ForEach-Object {
    [pscustomobject]@{
        Path   = $_.FullName.Substring($script:Root.Length).TrimStart('\').Replace('\', '/')
        Size   = $_.Length
        Sha256 = $(try { (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash } catch { $null })
    }
})
$manifest = [ordered]@{
    Tool             = 'Windows Compromise Scanner collector'
    CollectorVersion = $CollectorVersion
    FormatVersion    = 1
    Hostname         = $hostName
    StartTimeUtc     = ConvertTo-IsoTime $StartTime
    EndTimeUtc       = ConvertTo-IsoTime $EndTime
    IsAdmin          = $isAdmin
    Parameters       = [ordered]@{ Days = $Days; ExtraLogs = @($ExtraLogs); UseVss = [bool]$UseVss; NoFileInfo = [bool]$NoFileInfo }
    Steps            = @($script:Steps)
    Warnings         = @($script:Warnings)
    Files            = $fileList
}
Save-Json $manifest 'manifest.json'

if (-not $NoZip) {
    $zipPath = "$script:Root.zip"
    try {
        Add-Type -AssemblyName System.IO.Compression
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        if (Test-Path -LiteralPath $zipPath) { Remove-Item -LiteralPath $zipPath -Force }
        # Built entry by entry: ZipFile.CreateFromDirectory in .NET Framework writes '\' as the
        # path separator, which zip tools on Linux and Python's zipfile don't treat as folders.
        $top = Split-Path $script:Root -Leaf
        $zip = [IO.Compression.ZipFile]::Open($zipPath, [IO.Compression.ZipArchiveMode]::Create)
        try {
            foreach ($f in @(Get-ChildItem -LiteralPath $script:Root -Recurse -File -Force)) {
                $entryName = $top + '/' + $f.FullName.Substring($script:Root.Length).TrimStart('\').Replace('\', '/')
                [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, $f.FullName, $entryName, [IO.Compression.CompressionLevel]::Optimal) | Out-Null
            }
        } finally { $zip.Dispose() }
        $zipHash = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash
        Write-Log "Package: $zipPath"
        Write-Log "SHA256: $zipHash"
    } catch {
        Write-Log "Could not create the ZIP: $($_.Exception.Message). The result is in the folder $script:Root" 'ERROR'
    }
}

Write-Log ("Done. Steps: {0}, errors: {1}, warnings: {2}" -f $script:Steps.Count, $errors, $script:Warnings.Count)
