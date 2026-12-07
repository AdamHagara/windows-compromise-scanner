# Windows Compromise Scanner

Checks whether a Windows machine shows signs of compromise. A PowerShell collector exports event logs, a
Python analyzer runs ~60 built-in rules and ~2,400 SigmaHQ rules over them, and a gradient-boosted model
turns the results into a verdict. The rule findings, each with a MITRE ATT&CK technique, explain it.

Experimental. Built to avoid false alarms on clean machines, at the cost of missing many attacks.

## Usage

On the Windows machine, PowerShell as administrator (read-only; save to a USB drive):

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

Much of the code, rules and documentation was written with an AI assistant (Claude).

License: MIT, see [LICENSE](LICENSE).
