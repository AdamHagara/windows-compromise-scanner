# Clean scenario: install pending Windows updates (software only, no drivers) via the WUA COM API.
$ErrorActionPreference = 'Continue'
$session  = New-Object -ComObject Microsoft.Update.Session
$searcher = $session.CreateUpdateSearcher()
$result   = $searcher.Search("IsInstalled=0 and Type='Software' and IsHidden=0")
Write-Output "updates found: $($result.Updates.Count)"
if ($result.Updates.Count -eq 0) { return }
$coll = New-Object -ComObject Microsoft.Update.UpdateColl
foreach ($u in $result.Updates) {
    if (-not $u.EulaAccepted) { $u.AcceptEula() }
    Write-Output " - $($u.Title)"
    [void]$coll.Add($u)
}
$dl = $session.CreateUpdateDownloader(); $dl.Updates = $coll
Write-Output "download result: $($dl.Download().ResultCode)"
$inst = $session.CreateUpdateInstaller(); $inst.Updates = $coll
$r = $inst.Install()
Write-Output "install result: $($r.ResultCode), reboot required: $($r.RebootRequired)"
