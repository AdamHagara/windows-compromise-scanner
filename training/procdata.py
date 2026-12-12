"""Load proc_extract.py output into units (one attacked recording or one clean machine) with fold assignment.

Units: dict(name, label, group, fold, whole, counts, t0, t1, procs, logons, n_events)
  whole  True for whole attacked hosts (otrf_campaign, atlasv2, comiset_attacked, bots) and clean machines
Fold: attack unit -> fold of its dataset group; clean machine -> fold in which it is held out (cv_summary.json).
"""
from __future__ import annotations

import json
import pickle
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
ATTACK_GROUP = {"evtx_attack_samples": "EVTX-ATTACK-SAMPLES", "evtx_to_mitre": "EVTX-to-MITRE-Attack",
                "hayabusa_yamato": "Hayabusa+DeepBlueCLI", "deepbluecli": "Hayabusa+DeepBlueCLI",
                "otrf": "OTRF Security-Datasets", "splunk": "Splunk attack_data", "splunk_big": "Splunk attack_data",
                "atomic_evtx": "Atomic-EVTX", "otrf_campaign": "Whole-host campaigns", "atlasv2": "ATLASv2",
                "comiset_attacked": "Whole-host campaigns", "bots": "Splunk BOTS"}
WHOLE_SRC = ("otrf_campaign", "atlasv2", "comiset_attacked", "bots")


def load_units(proc_dir, cv_summary):
    summ = json.load(open(cv_summary))
    gfold = {f["attack_test"]: f["fold"] for f in summ["folds"]}
    mfold = {m: f["fold"] for f in summ["folds"] for m in f["clean_test"]}
    agg = {}
    for p in sorted(Path(proc_dir).rglob("*.pkl")):
        d = pickle.load(open(p, "rb"))
        src = d["source"]
        if src == "vm_adam" or src not in ATTACK_GROUP and not src.startswith("benign_"):
            continue
        if src.startswith("benign_"):
            key = ("clean", src[7:], src[7:])
        else:
            key = ("attack", f"{src}/{d['recording']}", ATTACK_GROUP[src], src in WHOLE_SRC)
        u = agg.get(key)
        if u is None:
            u = agg[key] = {"counts": Counter(), "procs": [], "logons": [], "n_events": 0, "t0": "", "t1": ""}
        u["counts"].update(d["counts"])
        u["procs"].extend(d["procs"])
        u["logons"].extend(d["logons"])
        u["n_events"] += d["n_events"]
        if d["t0"] and (not u["t0"] or d["t0"] < u["t0"]):
            u["t0"] = d["t0"]
        if d["t1"] > u["t1"]:
            u["t1"] = d["t1"]
    units = []
    for key, u in agg.items():
        if key[0] == "clean":
            name = key[1]
            if name not in mfold:
                continue
            units.append(dict(u, name=name, label=0, group="clean", fold=mfold[name], whole=True))
        else:
            if u["n_events"] == 0:
                continue
            units.append(dict(u, name=key[1], label=1, group=key[2], fold=gfold[key[2]], whole=key[3]))
    return units
