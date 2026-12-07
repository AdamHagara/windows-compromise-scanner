# Clean scenario: install software a normal home or office PC typically has.
# Some of it (remote-access tools, updaters, services, Run keys) is exactly what a naive
# detector would call suspicious, so it matters for false positives.
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$dl = 'C:\Users\Public\Downloads\installers'
New-Item -ItemType Directory -Force $dl | Out-Null

function Get-GitHubAsset([string]$Repo, [string]$Pattern) {
    $rel = Invoke-RestMethod "https://api.github.com/repos/$Repo/releases/latest" -Headers @{ 'User-Agent' = 'lab-setup' }
    ($rel.assets | Where-Object { $_.name -match $Pattern } | Select-Object -First 1).browser_download_url
}

function Install-App([string]$Name, [scriptblock]$Url, [string]$File, [string[]]$InstallArgs, [switch]$Msi) {
    try {
        $u = & $Url
        $path = Join-Path $dl $File
        Write-Output "[$Name] downloading $u"
        Invoke-WebRequest -Uri $u -OutFile $path -UseBasicParsing -UserAgent 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)'
        if ($Msi) {
            $p = Start-Process msiexec.exe -ArgumentList (@('/i', "`"$path`"", '/qn', '/norestart') + $InstallArgs) -Wait -PassThru
        } else {
            $p = Start-Process $path -ArgumentList $InstallArgs -Wait -PassThru
        }
        Write-Output "[$Name] exit code $($p.ExitCode)"
    } catch {
        Write-Output "[$Name] FAILED: $($_.Exception.Message)"
    }
}

Install-App 'Chrome'    { 'https://dl.google.com/chrome/install/googlechromestandaloneenterprise64.msi' } 'chrome.msi' @() -Msi
Install-App 'Firefox'   { 'https://download.mozilla.org/?product=firefox-msi-latest-ssl&os=win64&lang=en-US' } 'firefox.msi' @() -Msi
Install-App '7-Zip'     { Get-GitHubAsset 'ip7z/7zip' '-x64\.msi$' } '7zip.msi' @() -Msi
Install-App 'Notepad++' { Get-GitHubAsset 'notepad-plus-plus/notepad-plus-plus' 'Installer\.x64\.exe$' } 'npp.exe' @('/S')
Install-App 'VS Code'   { 'https://update.code.visualstudio.com/latest/win32-x64/stable' } 'vscode.exe' @('/VERYSILENT', '/NORESTART', '/MERGETASKS=!runcode')
Install-App 'Git'       { Get-GitHubAsset 'git-for-windows/git' '^Git-[\d.]+-64-bit\.exe$' } 'git.exe' @('/VERYSILENT', '/NORESTART')
Install-App 'Python'    {
        $v = ((Invoke-RestMethod 'https://www.python.org/api/v2/downloads/release/?is_published=true&pre_release=false') |
              Where-Object { $_.name -match '^Python 3\.\d+\.\d+$' } | Sort-Object { [version]($_.name -replace 'Python ', '') } | Select-Object -Last 1).name -replace 'Python ', ''
        "https://www.python.org/ftp/python/$v/python-$v-amd64.exe" } 'python.exe' @('/quiet', 'InstallAllUsers=1', 'PrependPath=1')
Install-App 'VLC'       {
        $page = (Invoke-WebRequest 'https://get.videolan.org/vlc/last/win64/' -UseBasicParsing).Links.href | Where-Object { $_ -match 'win64\.exe$' } | Select-Object -First 1
        "https://get.videolan.org/vlc/last/win64/$page" } 'vlc.exe' @('/L=1033', '/S')
Install-App 'TeamViewer' { 'https://download.teamviewer.com/download/TeamViewer_x64.exe' } 'teamviewer.exe' @('/S')
Install-App 'AnyDesk'   { 'https://download.anydesk.com/AnyDesk.exe' } 'anydesk.exe' @('--install', '"C:\Program Files (x86)\AnyDesk"', '--start-with-win', '--silent', '--create-shortcuts', '--create-desktop-icon')
Install-App 'Zoom'      { 'https://zoom.us/client/latest/ZoomInstallerFull.msi?archType=x64' } 'zoom.msi' @() -Msi
Install-App 'Steam'     { 'https://cdn.cloudflare.steamstatic.com/client/installer/SteamSetup.exe' } 'steam.exe' @('/S')
try { Invoke-WebRequest 'https://download.sysinternals.com/files/SysinternalsSuite.zip' -OutFile "$dl\sysinternals.zip" -UseBasicParsing } catch { Write-Output "[Sysinternals] FAILED: $($_.Exception.Message)" }
if (Test-Path "$dl\sysinternals.zip") { Expand-Archive "$dl\sysinternals.zip" 'C:\Tools\Sysinternals' -Force; Write-Output '[Sysinternals] extracted to C:\Tools\Sysinternals' }

Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall' |
    ForEach-Object { $_.GetValue('DisplayName') } | Where-Object { $_ } | Sort-Object -Unique
