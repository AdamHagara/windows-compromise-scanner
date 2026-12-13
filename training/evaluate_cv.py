"""Summarise a train.py run: out-of-fold verdicts with smoking guns, per-dataset detection, train-vs-CV gap.

    python training/evaluate_cv.py OUTDIR [--guns training/gun_candidates.json]

Reads OUTDIR/cv_predictions.csv, cv_summary.json, train_matrix.pkl, model.json; writes OUTDIR/metrics.json and
prints a Markdown summary.

Verdicts (as in wcs/ml.py): COMPROMISED if p >= fold COMPROMISED threshold, UNCLEAR if p >= fold UNCLEAR threshold,
else NO SIGNS. A smoking-gun hit lifts the verdict one step. Guns are evaluated honestly per fold: a candidate rule
that fired on any clean machine of the fold's TRAINING part is not a gun for that fold's test samples (this is
how the shipped list is built from all clean machines).

Definitions
  whole attacked hosts  attack_raw samples of otrf_campaign, atlasv2, comiset_attacked, bots
  clean machines        benign_full samples (all logs of one clean machine)
  F1 hosts              whole attacked hosts vs clean machines, UNCLEAR or worse = detected
  F1 samples            all attack samples (alone and mixed into clean logs) vs clean machines and their
                        1/6/24 h windows, UNCLEAR or worse = detected
"""
from __future__ import annotations

import csv
import json
import pickle
import sys
from collections import defaultdict
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

WHOLE = ("otrf_campaign/", "atlasv2/", "comiset_attacked/", "bots/", "labvm_pairs/", "gambit/")
LEVEL = {"NO SIGNS": 0, "UNCLEAR": 1, "COMPROMISED": 2}


def verdict(p, thr, thr_c, gun):
    v = 2 if p >= thr_c else (1 if p >= thr else 0)
    if gun:
        v = min(2, v + 1)
    return v


def f1(tp, fp, fn):
    return 2 * tp / max(2 * tp + fp + fn, 1)


def main(out: Path, cand_path: Path) -> dict:
    rows = list(csv.DictReader(open(out / "cv_predictions.csv")))
    cand = set(json.load(open(cand_path)))
    for r in rows:
        r["p"], r["thr"], r["thr_comp"] = float(r["p"]), float(r["thr"]), float(r["thr_comp"])
        r["label"], r["fold"] = int(r["label"]), int(r["fold"])
        r["g"] = set(filter(None, r.get("guns", "").split(";"))) & cand
    # clean machine -> fold, and its candidate hits
    mach_fold = {r["origin"]: r["fold"] for r in rows if r["type"] == "benign_full"}
    mach_hits = {r["origin"]: r["g"] for r in rows if r["type"] == "benign_full"}
    folds = sorted({r["fold"] for r in rows})
    noisy = {f: set().union(*[h for m, h in mach_hits.items() if mach_fold[m] != f] or [set()]) for f in folds}
    for r in rows:
        guns = r["g"] - noisy[r["fold"]]
        r["v0"] = verdict(r["p"], r["thr"], r["thr_comp"], False)
        r["v"] = verdict(r["p"], r["thr"], r["thr_comp"], bool(guns))
        r["gun_used"] = sorted(guns)

    clean = [r for r in rows if r["type"] == "benign_full"]
    hosts = [r for r in rows if r["type"] == "attack_raw" and r["origin"].startswith(WHOLE)]
    att = [r for r in rows if r["label"] == 1]
    neg = [r for r in rows if r["label"] == 0 and r["type"] != "benign_slice"]

    def cnt(rs, key, lvl):
        return sum(1 for r in rs if r[key] >= lvl)

    m = {"n_clean": len(clean), "n_hosts": len(hosts)}
    for key, tag in (("v0", "model"), ("v", "model+guns")):
        m[tag] = {
            "clean_compromised": cnt(clean, key, 2), "clean_unclear_plus": cnt(clean, key, 1),
            "clean_unclear_names": sorted(r["origin"] for r in clean if r[key] >= 1),
            "hosts_unclear_plus": cnt(hosts, key, 1), "hosts_compromised": cnt(hosts, key, 2),
            "hosts_missed": sorted(r["origin"] for r in hosts if r[key] == 0),
            "f1_hosts": f1(cnt(hosts, key, 1), cnt(clean, key, 1), len(hosts) - cnt(hosts, key, 1)),
            "f1_hosts_comp": f1(cnt(hosts, key, 2), cnt(clean, key, 2), len(hosts) - cnt(hosts, key, 2)),
            "f1_samples": f1(cnt(att, key, 1), cnt(neg, key, 1), len(att) - cnt(att, key, 1)),
            "f1_samples_comp": f1(cnt(att, key, 2), cnt(neg, key, 2), len(att) - cnt(att, key, 2)),
            "clean_windows_unclear_plus": cnt([r for r in neg if r["type"] != "benign_full"], key, 1) /
            max(1, len([r for r in neg if r["type"] != "benign_full"])),
        }
    per = defaultdict(lambda: [0, 0, 0])
    for r in att:
        if r["type"] != "attack_raw":
            continue
        g = r["group"]
        per[g][0] += 1
        per[g][1] += r["v"] >= 1
        per[g][2] += r["v"] >= 2
    m["per_dataset_raw"] = {g: {"n": a, "unclear_plus": b / a, "compromised": c / a} for g, (a, b, c) in
                            sorted(per.items())}
    from sklearn.metrics import roc_auc_score
    y = np.array([r["label"] for r in rows if r["type"] != "benign_slice"])
    p = np.array([r["p"] for r in rows if r["type"] != "benign_slice"])
    m["auc_cv"] = float(roc_auc_score(y, p))
    summ = json.load(open(out / "cv_summary.json"))
    m["fold_auc"] = {f["attack_test"]: round(f["auc"], 3) for f in summ["folds"]}
    ext = defaultdict(list)
    for e in summ.get("extra_tests", []):
        ext[e["host"]].append(verdict(e["p"], e["thr"], e["thr_comp"], False))
    m["extra_tests"] = {h: f"UNCLEAR+ in {sum(v >= 1 for v in vs)}/{len(vs)} fold models" for h, vs in ext.items()}
    # train vs CV gap: final model on its own training samples, final thresholds, no guns
    tm = pickle.load(open(out / "train_matrix.pkl", "rb"))
    from wcs.ml import probability
    model = json.load(open(out / "model.json"))
    ptr = np.array([probability(list(map(float, x)), model) for x in tm["X"]])
    meta = tm["Sall_meta"]
    ytr = tm["y"]
    keep = np.array([t != "benign_slice" for t, *_ in meta])
    m["auc_train"] = float(roc_auc_score(ytr[keep], ptr[keep]))
    t_u, t_c = model["threshold"], model["threshold_compromised"]
    tr_hosts = [i for i, (t, o, lab, g) in enumerate(meta) if t == "attack_raw" and o.startswith(WHOLE)]
    tr_clean = [i for i, (t, o, lab, g) in enumerate(meta) if t == "benign_full"]
    m["train_fit"] = {"hosts_unclear_plus": int(sum(ptr[i] >= t_u for i in tr_hosts)),
                      "hosts_compromised": int(sum(ptr[i] >= t_c for i in tr_hosts)),
                      "clean_unclear_plus": int(sum(ptr[i] >= t_u for i in tr_clean)),
                      "clean_compromised": int(sum(ptr[i] >= t_c for i in tr_clean)),
                      "n_hosts": len(tr_hosts), "n_clean": len(tr_clean)}
    json.dump(m, open(out / "metrics.json", "w"), indent=1)
    return m


def show(m):
    g, b = m["model+guns"], m["model"]
    print(f"| | model | model + guns |\n|---|---|---|")
    print(f"| Clean machines COMPROMISED | {b['clean_compromised']} / {m['n_clean']} | {g['clean_compromised']} / {m['n_clean']} |")
    print(f"| Clean machines UNCLEAR or worse | {b['clean_unclear_plus']} / {m['n_clean']} | {g['clean_unclear_plus']} / {m['n_clean']} |")
    print(f"| Whole attacked hosts UNCLEAR or worse | {b['hosts_unclear_plus']} / {m['n_hosts']} | {g['hosts_unclear_plus']} / {m['n_hosts']} |")
    print(f"| Whole attacked hosts COMPROMISED | {b['hosts_compromised']} / {m['n_hosts']} | {g['hosts_compromised']} / {m['n_hosts']} |")
    print(f"| F1 hosts (UNCLEAR+) | {b['f1_hosts']:.2f} | {g['f1_hosts']:.2f} |")
    print(f"| F1 samples (UNCLEAR+) | {b['f1_samples']:.2f} | {g['f1_samples']:.2f} |")
    print(f"| F1 samples (COMPROMISED) | {b['f1_samples_comp']:.2f} | {g['f1_samples_comp']:.2f} |")
    print(f"| Clean 1-24 h windows UNCLEAR+ | {b['clean_windows_unclear_plus']:.1%} | {g['clean_windows_unclear_plus']:.1%} |")
    print("clean UNCLEAR+:", g["clean_unclear_names"])
    print("hosts missed:", g["hosts_missed"])
    print("AUC cv", round(m["auc_cv"], 3), "train", round(m["auc_train"], 3), "train fit", m["train_fit"])
    print("fold AUC", m["fold_auc"])
    print("extra", m["extra_tests"])
    for k, v in m["per_dataset_raw"].items():
        print(f"  {k}: n={v['n']} UNCLEAR+ {v['unclear_plus']:.0%} COMP {v['compromised']:.0%}")


if __name__ == "__main__":
    o = Path(sys.argv[1])
    c = Path(sys.argv[3]) if len(sys.argv) > 3 else Path(__file__).with_name("gun_candidates.json")
    show(main(o, c))
