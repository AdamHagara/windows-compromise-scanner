# Clean scenario: ordinary user activity (browsing, documents, archives, developer tools).
# Runs as Administrator through guestcontrol; GUI apps are started and closed again.
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$work = 'C:\Users\Public\Documents\work'
New-Item -ItemType Directory -Force $work | Out-Null

function Step([string]$Name, [scriptblock]$Do) {
    Write-Output "== $Name"
    try { & $Do } catch { Write-Output "   failed: $($_.Exception.Message)" }
}

$sites = 'https://www.wikipedia.org', 'https://www.sme.sk', 'https://www.youtube.com', 'https://github.com',
         'https://www.microsoft.com', 'https://stackoverflow.com', 'https://www.google.com/search?q=weather+bratislava'

Step 'browse with Chrome, Edge and Firefox (headless)' {
    $chrome  = 'C:\Program Files\Google\Chrome\Application\chrome.exe'
    $edge    = 'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe'
    $firefox = 'C:\Program Files\Mozilla Firefox\firefox.exe'
    foreach ($b in @($chrome, $edge)) {
        if (-not (Test-Path $b)) { continue }
        foreach ($s in $sites) {
            $p = Start-Process $b -ArgumentList '--headless=new', '--disable-gpu', '--dump-dom', $s -PassThru -RedirectStandardOutput "$env:TEMP\dom.html" -WindowStyle Hidden
            $p | Wait-Process -Timeout 40 -ErrorAction SilentlyContinue; $p | Stop-Process -Force -ErrorAction SilentlyContinue
        }
    }
    if (Test-Path $firefox) {
        foreach ($s in $sites[0..2]) {
            $p = Start-Process $firefox -ArgumentList '--headless', '--screenshot', "$work\shot.png", $s -PassThru
            $p | Wait-Process -Timeout 60 -ErrorAction SilentlyContinue; $p | Stop-Process -Force -ErrorAction SilentlyContinue
        }
    }
}

Step 'download files' {
    Invoke-WebRequest 'https://www.gutenberg.org/cache/epub/1342/pg1342.txt' -OutFile "$work\book.txt" -UseBasicParsing
    Invoke-WebRequest 'https://upload.wikimedia.org/wikipedia/commons/a/a9/Example.jpg' -OutFile "$work\photo.jpg" -UseBasicParsing
    Invoke-WebRequest 'https://www.w3.org/WAI/ER/tests/xhtml/testfiles/resources/pdf/dummy.pdf' -OutFile "$work\invoice.pdf" -UseBasicParsing
}

Step 'office-like documents' {
    1..30 | ForEach-Object { "Line $_ of the monthly report, $(Get-Date -Format d)" } | Set-Content "$work\report.txt"
    Get-Process | Select-Object Name, CPU, WS | Export-Csv "$work\budget.csv" -NoTypeInformation
    $p = Start-Process notepad.exe "$work\report.txt" -PassThru; Start-Sleep 5; $p | Stop-Process -Force
    $npp = 'C:\Program Files\Notepad++\notepad++.exe'
    if (Test-Path $npp) { $p = Start-Process $npp "$work\budget.csv" -PassThru; Start-Sleep 5; $p | Stop-Process -Force }
    $p = Start-Process mspaint.exe "$work\photo.jpg" -PassThru; Start-Sleep 5; $p | Stop-Process -Force -ErrorAction SilentlyContinue
}

Step 'archives with 7-Zip and Explorer zip' {
    & 'C:\Program Files\7-Zip\7z.exe' a "$work\backup.7z" "$work\*.txt" "$work\*.csv" | Out-Null
    & 'C:\Program Files\7-Zip\7z.exe' x "$work\backup.7z" "-o$work\restored" -y | Out-Null
    Compress-Archive "$work\*.txt" "$work\docs.zip" -Force
    Expand-Archive "$work\docs.zip" "$work\unzipped" -Force
}

Step 'developer work: git, python, pip, VS Code' {
    $env:Path = [Environment]::GetEnvironmentVariable('Path', 'Machine')
    Set-Location $work
    git clone --depth 1 https://github.com/psf/requests.git 2>&1 | Out-Null
    python -m pip install --quiet requests rich 2>&1 | Out-Null
    python -c "import requests; print(requests.get('https://httpbin.org/get').status_code)"
    'print("hello")' | Set-Content "$work\hello.py"; python "$work\hello.py"
    $code = 'C:\Program Files\Microsoft VS Code\Code.exe'
    if (Test-Path $code) { $p = Start-Process $code $work -PassThru; Start-Sleep 20; Get-Process Code -ErrorAction SilentlyContinue | Stop-Process -Force }
}

Step 'media and misc' {
    $vlc = 'C:\Program Files\VideoLAN\VLC\vlc.exe'
    if (Test-Path $vlc) { $p = Start-Process $vlc '--intf dummy --play-and-exit --run-time=3 vlc://quit' -PassThru; $p | Wait-Process -Timeout 20 -ErrorAction SilentlyContinue }
    Start-Process calc.exe; Start-Sleep 3; Get-Process CalculatorApp, calc -ErrorAction SilentlyContinue | Stop-Process -Force
    Start-Process explorer.exe $work; Start-Sleep 3
}

Step 'Defender quick scan' { Start-MpScan -ScanType QuickScan }
Write-Output 'done'
