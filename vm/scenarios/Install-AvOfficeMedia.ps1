# Clean scenario: a third-party antivirus (touches LSASS, installs drivers and services),
# an office suite and a media player, plus a Defender signature update and scan.
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$dl = 'C:\Users\Public\Downloads\installers'
New-Item -ItemType Directory -Force $dl | Out-Null

function Get-File([string]$Url, [string]$Name) {
    $p = Join-Path $dl $Name
    Invoke-WebRequest $Url -OutFile $p -UseBasicParsing -UserAgent 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)'
    Write-Output "[$Name] $((Get-Item $p).Length) bytes"
    $p
}

try {   # Avast Free offline installer
    $p = Get-File 'https://bits.avcdn.net/productfamily_ANTIVIRUS/insttype_FREE/platform_WIN/installertype_FULL/build_RELEASE' 'avast.exe' | Select-Object -Last 1
    $r = Start-Process $p -ArgumentList '/silent' -Wait -PassThru; Write-Output "[Avast] exit $($r.ExitCode)"
} catch { Write-Output "[Avast] FAILED: $($_.Exception.Message)" }

try {   # LibreOffice: newest version from the download index
    $idx = (Invoke-WebRequest 'https://download.documentfoundation.org/libreoffice/stable/' -UseBasicParsing).Links.href |
           Where-Object { $_ -match '^\d+\.\d+\.\d+/$' } | Sort-Object { [version]$_.TrimEnd('/') } | Select-Object -Last 1
    $v = $idx.TrimEnd('/')
    $p = Get-File "https://download.documentfoundation.org/libreoffice/stable/$v/win/x86_64/LibreOffice_${v}_Win_x86-64.msi" 'libreoffice.msi' | Select-Object -Last 1
    $r = Start-Process msiexec.exe -ArgumentList '/i', "`"$p`"", '/qn', '/norestart' -Wait -PassThru; Write-Output "[LibreOffice $v] exit $($r.ExitCode)"
} catch { Write-Output "[LibreOffice] FAILED: $($_.Exception.Message)" }

try {   # VLC (direct mirror; get.videolan.org returns an HTML page)
    $f = (Invoke-WebRequest 'https://download.videolan.org/pub/videolan/vlc/last/win64/' -UseBasicParsing).Links.href | Where-Object { $_ -match 'win64\.msi$' } | Select-Object -First 1
    $p = Get-File "https://download.videolan.org/pub/videolan/vlc/last/win64/$f" 'vlc.msi' | Select-Object -Last 1
    $r = Start-Process msiexec.exe -ArgumentList '/i', "`"$p`"", '/qn', '/norestart' -Wait -PassThru; Write-Output "[VLC] exit $($r.ExitCode)"
} catch { Write-Output "[VLC] FAILED: $($_.Exception.Message)" }

try { Update-MpSignature; Start-MpScan -ScanType QuickScan; Write-Output '[Defender] updated and scanned' } catch { Write-Output "[Defender] $($_.Exception.Message)" }

# use the office suite and player once
$soffice = 'C:\Program Files\LibreOffice\program\soffice.exe'
if (Test-Path $soffice) {
    'Quarterly numbers' | Set-Content 'C:\Users\Public\Documents\q4.txt'
    & $soffice --headless --convert-to pdf --outdir 'C:\Users\Public\Documents' 'C:\Users\Public\Documents\q4.txt' | Out-Null
}
Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall' |
    ForEach-Object { $_.GetValue('DisplayName') } | Where-Object { $_ -match 'Avast|LibreOffice|VLC' } | Sort-Object -Unique
