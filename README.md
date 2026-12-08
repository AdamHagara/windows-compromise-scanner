# Windows Compromise Scanner

Checks whether a Windows machine shows signs of compromise. It reads the event logs, runs ~60 built-in
rules and ~2,400 SigmaHQ rules over them, and a gradient-boosted model turns the results into a verdict. The
rule findings, each with a MITRE ATT&CK technique, explain it.

Experimental. Built to avoid false alarms on clean machines, at the cost of missing many attacks.

## What it finds and what it misses

It looks for what attackers do on Windows, as recorded in the event logs: programs that start themselves
(services, scheduled tasks, Run keys), password theft, hidden or encoded PowerShell, remote access, turned-off
security tools, deleted logs and known hacking tools. Spyware that behaves like this is found too.

It does not scan files like an antivirus. Malware that only sits on disk, or does something that leaves no
trace in the logs, is not found. Use it next to an antivirus, not instead of one.

## Download and run

1. Download `WCS.exe` from [Releases](https://github.com/AdamHagara/windows-compromise-scanner/releases/latest).
   Nothing else is needed; it works offline.
2. Double-click it, allow the administrator prompt and click Start. It exports the event logs (read-only),
   scans them and writes `WCS_report_<computer>_<time>.pdf` next to `WCS.exe`, then opens it.

Windows SmartScreen may warn because the file is not signed: "More info", then "Run anyway".
Options: `WCS.exe --days 30` (recent events only), `WCS.exe D:\logs --out D:\report` (scan saved .evtx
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

| Verdict | Model score |
|---|---|
| COMPROMISED | ≥ 0.999 (above every clean machine in validation) |
| UNCLEAR | 0.990 to 0.999 (review the findings) |
| NO SIGNS OF COMPROMISE | < 0.990 |

## Results

Tested on attack datasets and clean machines the model never saw (6 folds, 2,460 attack recordings,
8 clean machines):

- Clean whole machines called COMPROMISED: 1 of 8 (rules alone: 8 of 8).
- Attacks called COMPROMISED: 7 to 10 %. UNCLEAR or worse: about 45 %.

## Limits

- Most clean training machines are fresh lab VMs. More logs from normally used PCs would help most.
- A clean result from incomplete logs (no Sysmon, no process auditing) means little; the report lists
  what is missing.

Details: [docs/model.md](docs/model.md) (model, data, results), [docs/rules.md](docs/rules.md) (rules).
Training: `training/`, see docs/model.md.
Data sources and licenses: [docs/DATA_SOURCES.md](docs/DATA_SOURCES.md).

Building the exe: `.github/workflows/release.yml` (runs on a `v*` tag). Bundled third-party material and
licenses, including the SigmaHQ rules (Detection Rule License 1.1): `THIRD_PARTY_NOTICES.txt` in each release.

Much of the code, rules and documentation was written with an AI assistant (Claude).

License: MIT, see [LICENSE](LICENSE).
