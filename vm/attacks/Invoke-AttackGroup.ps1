# Runs the Atomic Red Team tests of one group from groups.json, without cleanup
# (the traces are what we want to collect). Writes C:\WCS\attacks\executed-<group>.csv.
param(
    [Parameter(Mandatory)][string]$Group,
    [string]$GroupsFile = 'C:\WCS\attacks\groups.json',
    [int]$TimeoutSeconds = 90
)
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
Import-Module 'C:\AtomicRedTeam\invoke-atomicredteam\Invoke-AtomicRedTeam.psd1' -Force
Import-Module powershell-yaml
$atomics = 'C:\AtomicRedTeam\atomics'
$techniques = (Get-Content $GroupsFile -Raw | ConvertFrom-Json).$Group
if (-not $techniques) { throw "Unknown group $Group" }

# Tests that would cut off the lab's remote control or restart the VM mid-run.
$skip = 'shutdown|restart|reboot|logoff|log off|lock ?out|bsod|crash|Administrator.*(password|rename)|rename.*Administrator|VBox|disable.*(network|adapter|firewall rule.*all)'

$log = "C:\WCS\attacks\executed-$Group.csv"
"technique,test_number,test_name,executor,elevation_required,start_utc,end_utc" | Set-Content $log
foreach ($t in $techniques) {
    $yaml = Join-Path $atomics "$t\$t.yaml"
    if (-not (Test-Path $yaml)) { Write-Output "$t : no atomics"; continue }
    $tech = Get-Content $yaml -Raw | ConvertFrom-Yaml
    $n = 0
    foreach ($test in $tech.atomic_tests) {
        $n++
        if ($test.supported_platforms -notcontains 'windows') { continue }
        if ($test.executor.name -eq 'manual') { continue }
        if ($test.name -match $skip -or $test.description -match 'will (restart|reboot|shut ?down)') { Write-Output "$t #$n skipped: $($test.name)"; continue }
        $start = [DateTime]::UtcNow.ToString('o')
        Write-Output "$t #$n $($test.name)"
        try {
            Invoke-AtomicTest $t -TestNumbers $n -PathToAtomicsFolder $atomics -TimeoutSeconds $TimeoutSeconds -Confirm:$false 2>&1 |
                Out-String | Select-Object -First 1 | Out-Null
        } catch { Write-Output "   error: $($_.Exception.Message)" }
        $end = [DateTime]::UtcNow.ToString('o')
        '{0},{1},"{2}",{3},{4},{5},{6}' -f $t, $n, ($test.name -replace '"', "'"), $test.executor.name, [bool]$test.executor.elevation_required, $start, $end | Add-Content $log
    }
}
Write-Output 'done'
