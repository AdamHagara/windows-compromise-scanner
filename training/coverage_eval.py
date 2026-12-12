"""Effect of the 'insufficient audit data' floor (fewer than MIN process-creation events -> at least UNCLEAR).

    python training/coverage_eval.py OUTDIR UNITS_PKL [MIN]

Counts process-creation events (Sysmon 1 + Security 4688) of every whole attacked host and clean machine (units.pkl from
procdata.load_units) and reports which NO-SIGNS verdicts of OUTDIR/cv_predictions.csv (model + fold-honest guns, as in
evaluate_cv.py) the floor would lift to UNCLEAR.
"""
import csv, json, pickle, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from training.evaluate_cv import WHOLE, verdict  # noqa: E402

out, units = Path(sys.argv[1]), pickle.load(open(sys.argv[2], "rb"))
MIN = int(sys.argv[3]) if len(sys.argv) > 3 else 25
nproc = {}
for u in units:
    if u["whole"]:
        key = u["name"] if u["label"] == 0 else u["name"]
        nproc[key] = len(u["procs"])
m = json.load(open(out / "metrics.json"))
rows = list(csv.DictReader(open(out / "cv_predictions.csv")))
hosts = [r for r in rows if r["type"] == "attack_raw" and r["origin"].startswith(WHOLE)]
clean = [r for r in rows if r["type"] == "benign_full"]
missed = set(m["model+guns"]["hosts_missed"])
low_h = [r["origin"] for r in hosts if nproc.get(r["origin"], 999) < MIN]
low_c = [r["origin"] for r in clean if nproc.get(r["origin"], 999) < MIN]
print(f"MIN={MIN}: attacked hosts below: {low_h}\n  of which missed today: {sorted(set(low_h) & missed)}")
print(f"clean machines below: {low_c}")
print("min process events: attacked", sorted((nproc[r['origin']], r['origin']) for r in hosts if r['origin'] in nproc)[:6])
print("min process events: clean   ", sorted((nproc[r['origin']], r['origin']) for r in clean if r['origin'] in nproc)[:6])
