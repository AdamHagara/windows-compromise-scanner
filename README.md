# Windows Compromise Scanner

Checks whether a Windows machine shows signs of compromise. It reads the event logs, runs ~60 built-in
rules and ~2,400 SigmaHQ rules over them, and a gradient-boosted model turns the results into a verdict. The
rule findings, each with a MITRE ATT&CK technique, explain it.

Experimental. Results of the current model are below and in [docs/model.md](docs/model.md).

## What it finds and what it misses

It looks for what attackers do on Windows, as recorded in the event logs: programs that start themselves
(services, scheduled tasks, Run keys), password theft, hidden or encoded PowerShell, remote access, turned-off
security tools, deleted logs and known hacking tools. Spyware that behaves like this is found too.

It does not scan files like an antivirus. Malware that only sits on disk, or does something that leaves no
trace in the logs, is not found. Use it next to an antivirus, not instead of one.

## Download and run

1. Download `WCS.exe` from [Releases](https://github.com/AdamHagara/windows-compromise-scanner/releases/latest).
   Nothing else is needed; it works offline.
2. Double-click it, allow the administrator prompt and click Start. It exports the event logs (read-only)
   and scans them. The window then shows a short summary (verdict, score, the top findings) with buttons to
   open the full report in the browser (`WCS_report_<computer>_<time>.html`, written next to `WCS.exe`), save
   it as PDF, or open the folder.

Windows SmartScreen may warn because the file is not signed: "More info", then "Run anyway".
Options: `WCS.exe --days 30` (recent events only), `WCS.exe --pdf` (also write the PDF), `WCS.exe D:\logs --out D:\report` (scan saved .evtx
files or collector ZIPs, and also write JSON, HTML and Markdown). With arguments it runs in the console (`WCS.exe --cli` scans this computer without the window);
`WCS.exe --help` lists the rest.

## From source

Collect on the Windows machine, PowerShell as administrator (read-only; save to a USB drive):

```powershell
powershell.exe -ExecutionPolicy Bypass -File .\collector\Invoke-WcsCollection.ps1 -OutputPath E:\
```

Analyze (Python 3.10+):

```bash
pip install -r requirements.txt
./scripts/fetch_sigma.sh
python -m wcs scan WCS_HOST_20261207.zip --sigma sigma/rules/windows --out report/
```

Output: `report.html`, `report.md`, `report.json`.

| Verdict | Suspicion score (0-100) |
|---|---|
| COMPROMISED | 90-100 (above every clean machine in validation) |
| UNCLEAR | 50-89 (review the findings) |
| NO SIGNS OF COMPROMISE | 0-49 |

A hit from a known hack tool or credential-theft rule (`wcs/data/smoking_guns.json`) raises the verdict
one step.

## Results

Model v1.6, cross-validated: each test fold holds out a whole data source together with its clean
machines, so every number below comes from machines the model did not train on. About 2,900 attack
recordings, 46 whole attacked computers, 44 clean computers.

| | Result |
|---|---|
| Attacked computers flagged (UNCLEAR or COMPROMISED) | 35 of 46 (38 of 46 with the insufficient-audit-data floor) |
| Attacked computers called COMPROMISED | 17 of 46 |
| Clean computers called COMPROMISED | 0 of 44 |
| Clean computers called UNCLEAR | 7 of 44 |
| F1, whole attacked computers vs clean computers (UNCLEAR or worse) | 0.80 |
| F1, all attack recordings vs clean machines and time windows (UNCLEAR or worse) | 0.67 |

The numbers change with every model version and move by about two computers between runs with a different
fold layout; docs/model.md keeps the history and docs/STATE.md the per-dataset numbers.

## Limits

- A short intrusion on a lived-in PC can come back NO SIGNS: 12 paired lab-VM intrusions (ransomware, credential theft,
  recon/exfiltration, LOLBin persistence, Defender on) next to ordinary admin activity were all scored NO SIGNS (3 / 100),
  like their clean twins. Logs with fewer than 25 process-creation events are reported as UNCLEAR (insufficient audit data).

- Clean machines: lab VMs, university lab PCs (COMISET), company workstations (Splunk BOTS), a GitHub
  Actions runner, two own computers and eight simulated workstations from the DEDALE testbed. Logs from more everyday PCs would help most.
- A clean result from incomplete logs (no Sysmon, no process auditing) means little; the report lists
  what is missing.

Details: [docs/model.md](docs/model.md) (model, data, results), [docs/rules.md](docs/rules.md) (rules).
Training: `training/`, see docs/model.md.
Data sources and licenses: [docs/DATA_SOURCES.md](docs/DATA_SOURCES.md).

Building the exe: `.github/workflows/release.yml` (runs on a `v*` tag). Bundled third-party material and
licenses, including the SigmaHQ rules (Detection Rule License 1.1): `THIRD_PARTY_NOTICES.txt` in each release.

Much of the code, rules and documentation was written with an AI assistant (Claude).

License: MIT, see [LICENSE](LICENSE).
