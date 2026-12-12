"""Evaluate chain_scores.pkl (training/chains.py) on whole hosts and clean machines; alone and OR-ed with the shipped
verdicts of an evaluate_cv.py run.   python training/chains_eval.py OUTDIR UNITS_PKL"""
import csv, json, pickle, sys
from pathlib import Path
import numpy as np
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
out = Path(sys.argv[1]); units = pickle.load(open(sys.argv[2], "rb"))
d = pickle.load(open(out / (sys.argv[3] if len(sys.argv) > 3 else "chain_scores.pkl"), "rb")); S, thr = d["S"], d["thr"]
fold = {u["name"]: u["fold"] for u in units}
lab = {u["name"]: u["label"] for u in units if u["whole"]}
miss = set(json.load(open(out / "metrics.json"))["model+guns"]["hosts_missed"])
for vi, vname in enumerate(("host_top", "sess_top")):
    for q, qn in ((0, "UNCLEAR(p95)"), (1, "COMPROMISED(max)")):
        tp = [n for n in lab if lab[n] and S[n][vi] >= thr[fold[n]][q][vi]]
        fp = [n for n in lab if not lab[n] and S[n][vi] >= thr[fold[n]][q][vi]]
        nh = sum(lab.values()); nc = len(lab) - nh
        print(f"{vname} {qn}: hosts {len(tp)}/{nh}, clean FP {len(fp)}/{nc}; missed-11 caught {len(set(tp) & miss)}; clean FP {sorted(fp)}")
        if q == 0:
            print("   caught from missed:", sorted(set(tp) & miss))
from sklearn.metrics import roc_auc_score
y = [lab[n] for n in lab]
for vi in (0, 1):
    print("AUC", vi, round(roc_auc_score(y, [S[n][vi] for n in lab]), 3))
