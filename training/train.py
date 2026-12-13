"""Stage 2: build labelled samples from the extracted records, cross-validate, train the final model.

Sample types
  attack_raw    one attack recording on its own (label 1)
  attack_mixed  one attack recording merged with a clean background window from a held-out-compatible
                clean machine (label 1). This is what a real scan looks like: an attack buried in normal logs.
  benign_full   all logs of one clean machine (label 0)
  benign_window a time window (1 h / 6 h / 24 h) of one clean machine (label 0)
  benign_slice  a contiguous run of N events from one channel of one clean machine (label 0). Mimics the
                small single-channel files that many attack datasets consist of.

Validation: leave-one-source-out. Each fold holds out one whole attack dataset AND one group of clean
machines; mixed attack samples in the test fold only use backgrounds from the held-out clean machines.

Usage: python training/train.py /home/user/rec OUTDIR
"""
from __future__ import annotations

import json
import pickle
import random
import sys
from collections import defaultdict
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from wcs.features import FEATURE_NAMES, aggregate  # noqa: E402

REC = Path(sys.argv[1])
OUT = Path(sys.argv[2])
OUT.mkdir(parents=True, exist_ok=True)
RNG = random.Random(7)

ATTACK_GROUP = {"evtx_attack_samples": "EVTX-ATTACK-SAMPLES", "evtx_to_mitre": "EVTX-to-MITRE-Attack",
                "hayabusa_yamato": "Hayabusa+DeepBlueCLI", "deepbluecli": "Hayabusa+DeepBlueCLI",
                "otrf": "OTRF Security-Datasets", "splunk": "Splunk attack_data", "atomic_evtx": "Atomic-EVTX",
                "otrf_campaign": "Whole-host campaigns", "atlasv2": "ATLASv2",
                "comiset_attacked": "Whole-host campaigns", "bots": "Splunk BOTS", "labvm_pairs": "Lab-VM pairs", "gambit": "GAMBiT"}
# fold k: (held-out attack dataset, held-out clean machines)
FOLDS = [
    ("EVTX-ATTACK-SAMPLES", ["win10-client"]),
    ("EVTX-to-MITRE-Attack", ["win11-client"]),
    ("OTRF Security-Datasets", ["win11-client-2023"]),
    ("Splunk attack_data", ["win2022-ad", "win7-x86"]),
    ("Hayabusa+DeepBlueCLI", ["win2022-evtx", "win2022-0-20348-azure"]),
    ("Atomic-EVTX", ["atomic-evtx-win10"]),   # attacks and clean logs from the same machine
    ("Whole-host campaigns", []),             # OTRF APT29/APT3/LSASS campaigns, every log of an attacked host
    ("ATLASv2", ["atlasv2-h1", "atlasv2-h2"]),  # attack day and benign days of the same two hosts
    ("Splunk BOTS", "bots"),                    # attacked and clean workstations of the same company
    ("GAMBiT", "gambit-"),                      # E02P01: attacked hosts and their own pre-attack logs
    ("Lab-VM pairs", "labvm-pair"),            # attack twins and clean twins of the same lab VM (vm/run-pairs.sh)
]
_ENV = __import__("os").environ
# Sources left out of a run: comma-separated prefixes of "source/recording" (e.g. "bots/bots1-,benign_<machine>")
EXCLUDE = tuple(x for x in _ENV.get("WCS_EXCLUDE", "").split(",") if x)
# Splunk attack_data logs of 20 MB or more are merged into their recordings only when WCS_SPLUNK_BIG=1
SPLUNK_BIG = bool(int(_ENV.get("WCS_SPLUNK_BIG", "0")))
# Candidate smoking-gun Sigma rules (training/guns.py); their hits per sample go to cv_predictions.csv
GUN_CANDIDATES = set(__import__("json").load(open(Path(__file__).with_name("gun_candidates.json"))))


def sample_guns(records):
    out = set()
    for r in records:
        for h in r["h"]:
            if h[0] == "s" and str(h[1])[6:] in GUN_CANDIDATES:
                out.add(str(h[1])[6:])
    return ";".join(sorted(out))
# Held-out test sets that are not used for training: whole attacked machines (label 1).
EXTRA_TESTS = {"comiset_lab": {}}
N_MIX = 2          # mixed samples per attack recording
N_SLICES = 40      # channel slices per clean machine


# ------------------------------------------------------------------------------------------------
def load():
    rec = defaultdict(lambda: {"records": [], "n_events": 0, "channels": defaultdict(int)})
    meta = {}
    for p in sorted(REC.rglob("*.pkl")):
        d = pickle.load(open(p, "rb"))
        if d["source"] == "splunk_big":
            if not SPLUNK_BIG:
                continue
            d["source"] = "splunk"
        if EXCLUDE and (d["source"].startswith(EXCLUDE) or f'{d["source"]}/{d["recording"]}'.startswith(EXCLUDE)):
            continue
        key = (d["source"], d["recording"])
        r = rec[key]
        r["records"].extend(d["records"])
        r["n_events"] += d["n_events"]
        for c, n in d["channels"].items():
            r["channels"][c] += n
        meta[key] = d["label"]
    attacks = defaultdict(list)   # group -> list of (name, records)
    machines = defaultdict(lambda: {"records": [], "n_events": 0, "channels": defaultdict(int)})
    vm = {"records": [], "n_events": 0, "channels": defaultdict(int)}
    for (src, name), r in rec.items():
        if src.startswith("benign_") or src == "vm_adam":
            m = vm if src == "vm_adam" else machines[src[len("benign_"):]]
            m["records"].extend(r["records"])
            m["n_events"] += r["n_events"]
            for c, n in r["channels"].items():
                m["channels"][c] += n
        elif src in EXTRA_TESTS:
            EXTRA_TESTS[src].setdefault(name, []).extend(r["records"])
        else:
            if r["n_events"] == 0:
                continue
            recs = r["records"]
            if (src == "atomic_evtx" and "T1070.001" not in name) or src == "atlasv2":
                # (ATLASv2: each attack-scenario export also starts with a 1102 from the capture procedure)
                # Capture artefact: every Atomic-EVTX recording starts with cleared logs, so "log cleared"
                # identified the dataset, not the attack. Keep it only for the log-clearing tests.
                recs = [x for x in recs if "log_cleared" not in x["f"]]
            attacks[ATTACK_GROUP[src]].append((f"{src}/{name}", recs, r["n_events"]))
    for m in list(machines.values()) + [vm]:
        m["records"].sort(key=lambda x: (x["t"] or 0))
    return attacks, dict(machines), vm


def windows(m, hours):
    import bisect
    recs = [r for r in m["records"] if r["t"]]
    ts = [r["t"] for r in recs]          # already sorted in load()
    if not ts:
        return []
    out = []
    step = hours * 3600
    t = ts[0]
    while t <= ts[-1]:
        a, b = bisect.bisect_left(ts, t), bisect.bisect_left(ts, t + step)
        if b > a:
            out.append(recs[a:b])
        t += step
    return out


def slices(m, n):
    by_ch = defaultdict(list)
    for r in m["records"]:
        by_ch[r["c"]].append(r)
    chans = [c for c in m["channels"] if m["channels"][c] > 0]
    out = []
    for _ in range(n):
        c = RNG.choice(chans)
        total = m["channels"][c]
        size = int(round(10 ** RNG.uniform(1, 4.5)))
        start = RNG.randint(0, max(0, total - size))
        recs = [r for r in by_ch.get(c, []) if start <= r["i"] < start + size]
        out.append(recs)
    return out


def benign_samples(name, m):
    S = [("benign_full", name, m["records"])]
    for h in (1, 6, 24):
        S += [(f"benign_window_{h}h", name, w) for w in windows(m, h)]
    S += [("benign_slice", name, s) for s in slices(m, N_SLICES)]
    return S


def background_pool(m):
    """Clean backgrounds for mixing: windows of several lengths plus the whole machine."""
    pool = [m["records"]]
    for h in (1, 6, 24):
        pool += windows(m, h)
    return pool


_FEAT = {}


def _feat_one(i):
    return aggregate(_FEAT["samples"][i][2], _FEAT["ctx"])


def featurize(samples, ctx):
    """Feature vectors for all samples, on all cores (fork: workers share the records in memory)."""
    import multiprocessing as mp
    _FEAT["samples"], _FEAT["ctx"] = samples, ctx
    order = sorted(range(len(samples)), key=lambda i: -len(samples[i][2]))  # big ones first
    with mp.get_context("fork").Pool(int(__import__("os").environ.get("WORKERS", "4"))) as pool:
        res = pool.map(_feat_one, order, chunksize=4)
    X = np.zeros((len(samples), len(res[0])), dtype=np.float32)
    for i, v in zip(order, res):
        X[i] = v
    return X


MONOTONIC = bool(int(__import__("os").environ.get("WCS_MONO", "0")))  # tried: worse (docs/model.md)
USE_NOVEL = bool(int(__import__("os").environ.get("WCS_NOVEL", "0")))  # off: it hurt in CV (docs/model.md)
# Command-line model as extra features (needs wcs.features cmd_* features): tried 2026-12-08, no gain
USE_CMD = bool(int(__import__("os").environ.get("WCS_CMD", "0")))
USE_PAIRS = bool(int(__import__("os").environ.get("WCS_PAIRS", "0")))


def make_context(machines, names):
    """What is normal on the given clean machines (only training machines are passed in)."""
    rules, pairs = set(), set()
    for n in names:
        for r in machines[n]["records"]:
            for src, rid, sev, _ in r["h"]:
                if sev >= 2:
                    rules.add(rid)
            if "pair" in r["k"]:
                pairs.add(r["k"]["pair"])
    if not USE_NOVEL:
        rules = set()
    return {"common_rules": rules, "common_pairs": pairs if USE_PAIRS else None}


# ------------------------------------------------------------------------------------------------
def rules_verdict(records, skip=frozenset()):
    """Current heuristic verdict from rule hits only (built-in + Sigma >= medium), as in scanner.py.
    skip: rule IDs to ignore (the 'rules + clean allowlist' baseline)."""
    crit, high, med = set(), set(), set()
    for r in records:
        for src, rid, sev, _ in r["h"]:
            if rid in skip:
                continue
            if sev == 4:
                crit.add(rid)
            elif sev == 3:
                high.add(rid)
            elif sev == 2:
                med.add(rid)
    if crit or len(high) >= 2:
        return 3
    if high or len(med) >= 3:
        return 2
    if med:
        return 1
    return 0


# ------------------------------------------------------------------------------------------------
# Command-line model (wcs.cmdline), stacked: training samples get out-of-fold command-line scores, so the host
# model does not learn to trust scores that memorised the training attacks.
EXTRA_UNITS = {}
CMD = {}   # "texts", "index", "X", "units"


def cmd_prepare(attacks, machines):
    from wcs.cmdline import matrix
    units = {}
    for g, recs in attacks.items():
        units[g] = (1, [r for _, rr, _ in recs for r in rr])
    for m, d in machines.items():
        units["benign:" + m] = (0, d["records"])
    texts = sorted({r["k"]["cl"] for _, rr in units.values() for r in rr if "cl" in r["k"]})
    index = {t: i for i, t in enumerate(texts)}
    CMD.update(texts=texts, index=index, units=units)
    print(f"command lines: {len(texts)} unique", flush=True)
    CMD["X"] = matrix(texts)


def _cmd_fit(unit_names, C=1.0):
    from wcs.cmdline import fit
    rows, lab, w = [], [], []
    for u in unit_names:
        label, recs = CMD["units"][u]
        ids = sorted({CMD["index"][r["k"]["cl"]] for r in recs if "cl" in r["k"]})
        if not ids:
            continue
        rows += ids
        lab += [label] * len(ids)
        w += [1.0 / len(ids)] * len(ids)
    lab, w = np.array(lab), np.array(w)
    for c in (0, 1):
        w[lab == c] /= max(w[lab == c].sum(), 1e-9)
    return fit(CMD["X"][rows], lab, w * len(w), C=C)


def _cmd_score(unit_names, model):
    from wcs.cmdline import predict
    for u in unit_names:
        recs = CMD["units"][u][1]
        ids = sorted({CMD["index"][r["k"]["cl"]] for r in recs if "cl" in r["k"]})
        if not ids:
            continue
        sc = dict(zip(ids, predict(CMD["X"][ids], model)))
        for r in recs:
            if "cl" in r["k"]:
                r["cs"] = float(sc[CMD["index"][r["k"]["cl"]]])


def cmd_stack(train_units, test_units, k=5):
    """Out-of-fold scores for training units, full-model scores for test units. Returns the full model."""
    tr = sorted(train_units)
    for i in range(k):
        part = tr[i::k]
        _cmd_score(part, _cmd_fit([u for u in tr if u not in part]))
    full = _cmd_fit(tr)
    _cmd_score(sorted(test_units), full)
    return full


def _cmd_extra():
    from wcs.cmdline import matrix
    extra_texts = sorted({r["k"]["cl"] for _, rr in EXTRA_UNITS.values() for r in rr if "cl" in r["k"]}
                         - set(CMD["index"]))
    if extra_texts:
        from scipy.sparse import vstack
        base = len(CMD["texts"])
        CMD["texts"] += extra_texts
        CMD["index"].update({t: base + i for i, t in enumerate(extra_texts)})
        CMD["X"] = vstack([CMD["X"], matrix(extra_texts)]).tocsr()
    CMD["units"].update(EXTRA_UNITS)


def build(attacks_by_group, machines, groups, mach_names, mix_pool_names, rng):
    S = []  # (type, origin, records, label, group)
    pool = []
    for mn in mix_pool_names:
        pool += background_pool(machines[mn])
    for g in groups:
        for name, recs, n in attacks_by_group[g]:
            S.append(("attack_raw", name, recs, 1, g))
            for _ in range(N_MIX):
                bg = rng.choice(pool)
                S.append(("attack_mixed", name, recs + bg, 1, g))
    for mn in mach_names:
        for typ, origin, recs in benign_samples(mn, machines[mn]):
            S.append((typ, origin, recs, 0, "benign:" + mn))
    return S


def _wkey(s):
    if s[3] == 1:
        return (s[4], "mixed" if s[0] == "attack_mixed" else "raw")
    t = "slice" if s[0] == "benign_slice" else ("full" if s[0] == "benign_full" else "window")
    return (s[4], t)


def weights(S):
    """Each attack dataset gets the same total weight (raw and mixed halves); clean machines together match
    the attacks, split equally between whole machines, time windows and channel slices."""
    cnt = defaultdict(int)
    for s in S:
        cnt[_wkey(s)] += 1
    att_groups = {k[0] for k in cnt if not k[0].startswith("benign:")}
    ben_groups = {k[0] for k in cnt if k[0].startswith("benign:")}
    w = []
    for s in S:
        k = _wkey(s)
        kinds = len([x for x in cnt if x[0] == k[0]])
        if s[3] == 1:
            w.append(1.0 / (cnt[k] * kinds * len(att_groups)))
        else:
            share = {"full": 0.4, "window": 0.4, "slice": 0.2}[k[1]]
            w.append(share / (cnt[k] * len(ben_groups)))
    w = np.array(w)
    return w / w.mean()


def make_model():
    from sklearn.ensemble import HistGradientBoostingClassifier
    # Monotonic: more suspicious activity can never lower the score. Stops the model from learning
    # "this environment's normal noise means clean" patterns that do not transfer to other machines.
    mono = [1] * len(FEATURE_NAMES) if MONOTONIC else None
    env = __import__("os").environ
    return HistGradientBoostingClassifier(max_iter=int(env.get("WCS_ITER", 150)),
                                          learning_rate=float(env.get("WCS_LR", 0.06)),
                                          max_leaf_nodes=int(env.get("WCS_LEAVES", 12)),
                                          min_samples_leaf=int(env.get("WCS_MINLEAF", 20)),
                                          l2_regularization=float(env.get("WCS_L2", 1.0)), random_state=0,
                                          monotonic_cst=mono)


def pick_threshold(S, X, y, w, target_fpr=0.05, return_both=False):
    """Threshold from out-of-fold predictions inside the training data (inner leave-one-group-out), so it is
    not set on predictions the model has memorised. Chosen so that at most target_fpr of the clean whole
    machines and >=6 h windows score above it."""
    groups = np.array([s[4] for s in S])
    oof = np.zeros(len(S))
    att = sorted({g for g in groups if not g.startswith("benign:")})
    ben = sorted({g for g in groups if g.startswith("benign:")})
    k = min(len(att), len(ben))
    for i in range(k):
        test_g = set(att[i::k]) | set(ben[i::k])
        te = np.array([g in test_g for g in groups])
        clf = make_model().fit(X[~te], y[~te], sample_weight=w[~te])
        oof[te] = clf.predict_proba(X[te])[:, 1]
    hard = np.array([s[3] == 0 and s[0] != "benign_slice" for s in S])
    neg = np.sort(oof[hard])
    q = int(np.ceil(len(neg) * (1 - target_fpr))) - 1
    t_unclear = float(min(max(neg[max(q, 0)] + 1e-6, 0.3), 0.99))
    # COMPROMISED only above every clean sample seen out-of-fold (zero false alarms inside training)
    t_comp = float(min(max(neg[-1] + 1e-6, t_unclear), 0.999))
    if return_both:
        return t_unclear, t_comp, oof
    return t_unclear


def main():
    attacks, machines, vm = load()
    if USE_CMD:
        cmd_prepare(attacks, machines)
    for tname, recs_by in (EXTRA_TESTS.items() if USE_CMD else ()):
        for hn, recs in recs_by.items():
            EXTRA_UNITS["x:" + tname + hn] = (1, recs)
    if USE_CMD:
        EXTRA_UNITS["x:vm"] = (0, vm["records"])
        _cmd_extra()

    print({g: len(v) for g, v in attacks.items()}, {m: v["n_events"] for m, v in machines.items()},
          "vm", vm["n_events"], flush=True)
    from sklearn.metrics import roc_auc_score

    rows = []          # per test sample results
    fold_summ = []
    vm_scores = []
    extra_scores = []
    # clean machines not named in FOLDS (e.g. COMISET lab PCs) are spread over the folds as extra test machines
    # a string instead of a list names a machine prefix (all clean BOTS workstations go to the BOTS fold)
    fold_def = [(g, sorted(m for m in machines if m.startswith(ms)) if isinstance(ms, str) else ms)
                for g, ms in FOLDS if g in attacks]
    named = {m for _, ms in fold_def for m in ms}
    extra = sorted(m for m in machines if m not in named)
    folds = [(g, list(ms) + extra[i::len(fold_def)]) for i, (g, ms) in enumerate(fold_def)]
    for fi, (att_g, ben_m) in enumerate(folds):
        rng = random.Random(fi)
        tr_g = [g for g in attacks if g != att_g]
        tr_m = [m for m in machines if m not in ben_m]
        Str = build(attacks, machines, tr_g, tr_m, tr_m, rng)
        Ste = build(attacks, machines, [att_g], ben_m, ben_m, rng)
        ctx = make_context(machines, tr_m)
        if USE_CMD:
            cmd_stack(tr_g + ["benign:" + m for m in tr_m], [att_g] + ["benign:" + m for m in ben_m] +
                      list(EXTRA_UNITS))
        Xtr, Xte = featurize(Str, ctx), featurize(Ste, ctx)
        ytr = np.array([s[3] for s in Str])
        yte = np.array([s[3] for s in Ste])
        wtr = weights(Str)
        clf = make_model().fit(Xtr, ytr, sample_weight=wtr)
        thr, thr_c, _ = pick_threshold(Str, Xtr, ytr, wtr, return_both=True)
        pte = clf.predict_proba(Xte)[:, 1]
        skip = frozenset(ctx["common_rules"])
        for s, p in zip(Ste, pte):
            rows.append({"fold": fi, "type": s[0], "origin": s[1], "label": s[3], "group": s[4],
                         "p": float(p), "pred": int(p >= thr), "pred_comp": int(p >= thr_c),
                         "thr_comp": thr_c, "rules": rules_verdict(s[2]),
                         "rules_allow": rules_verdict(s[2], skip), "thr": thr, "guns": sample_guns(s[2])})
        if vm["n_events"]:
            pv = clf.predict_proba(featurize([("vm", "vm", vm["records"])], ctx))[:, 1][0]
            vm_scores.append({"fold": fi, "p": float(pv), "thr": thr, "thr_comp": thr_c, "rules": rules_verdict(vm["records"]),
                              "rules_allow": rules_verdict(vm["records"], skip)})
        for tname, recs_by in EXTRA_TESTS.items():
            for hn, recs in recs_by.items():
                recs = sorted(recs, key=lambda x: (x["t"] or 0))
                pe = clf.predict_proba(featurize([(tname, hn, recs)], ctx))[:, 1][0]
                extra_scores.append({"fold": fi, "test": tname, "host": hn, "p": float(pe), "thr": thr,
                                     "thr_comp": thr_c, "rules": rules_verdict(recs)})
        auc = roc_auc_score(yte, pte)
        fold_summ.append({"fold": fi, "attack_test": att_g, "clean_test": ben_m, "auc": auc, "thr": thr,
                          "thr_comp": thr_c,
                          "n_train": len(Str), "n_test": len(Ste)})
        print(f"fold {fi} test={att_g}+{ben_m} auc={auc:.3f} thr={thr:.3f} n_tr={len(Str)} n_te={len(Ste)}",
              flush=True)

    # final model on everything ---------------------------------------------------------------------
    rng = random.Random(99)
    Sall = build(attacks, machines, list(attacks), list(machines), list(machines), rng)
    ctx = make_context(machines, list(machines))
    cmd_full = cmd_stack(list(attacks) + ["benign:" + m for m in machines], list(EXTRA_UNITS)) if USE_CMD \
        else None
    Xall = featurize(Sall, ctx)
    yall = np.array([s[3] for s in Sall])
    wall = weights(Sall)
    clf = make_model().fit(Xall, yall, sample_weight=wall)
    thr, thr_c, _ = pick_threshold(Sall, Xall, yall, wall, return_both=True)
    thr_cv = float(np.median([f["thr"] for f in fold_summ]))
    thr_final = thr
    pv = None
    if vm["n_events"]:
        pv = float(clf.predict_proba(featurize([("vm", "vm", vm["records"])], ctx))[:, 1][0])
    export(clf, thr_final, OUT / "model.json", ctx, thr_c, cmd_full)
    json.dump({"folds": fold_summ, "vm_cv_scores": vm_scores, "extra_tests": extra_scores, "vm_final": pv, "thr_train": thr,
               "thr_cv_median": thr_cv, "thr_final": thr_final, "thr_comp_final": thr_c,
               "n_samples": len(Sall)}, open(OUT / "cv_summary.json", "w"), indent=1)
    import csv
    with open(OUT / "cv_predictions.csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    # permutation-free importance: total split gain per feature
    imp = feature_gain(clf)
    json.dump(imp, open(OUT / "feature_gain.json", "w"), indent=1)
    pickle.dump({"Sall_meta": [(s[0], s[1], s[3], s[4]) for s in Sall], "X": Xall, "y": yall},
                open(OUT / "train_matrix.pkl", "wb"))
    print("final thr", thr_final, "vm", pv)


def export(clf, thr, path, ctx, thr_comp=None, cmd=None):
    trees = []
    for it in clf._predictors:
        nodes = it[0].nodes
        t = []
        for n in nodes:
            if n["is_leaf"]:
                t.append([-1, 0.0, 0, 0, float(n["value"])])
            else:
                t.append([int(n["feature_idx"]), float(n["num_threshold"]), int(n["left"]), int(n["right"]),
                          1.0 if n["missing_go_to_left"] else 0.0])
        trees.append(t)
    base = float(np.ravel(clf._baseline_prediction)[0])
    model = {"format": "wcs-gbt-1", "features": FEATURE_NAMES, "baseline": base, "threshold": thr,
             "threshold_compromised": thr_comp if thr_comp is not None else thr,
             "common_rules": sorted(ctx["common_rules"]),
             "common_pairs": sorted(ctx["common_pairs"]) if ctx["common_pairs"] is not None else None,
             "trees": trees,
             "cmd": {k: v for k, v in cmd.items() if not k.startswith("_")} if cmd else None}
    path.write_text(json.dumps(model, separators=(",", ":")))


def feature_gain(clf):
    g = defaultdict(float)
    for it in clf._predictors:
        for n in it[0].nodes:
            if not n["is_leaf"]:
                g[FEATURE_NAMES[int(n["feature_idx"])]] += float(n["gain"])
    tot = sum(g.values()) or 1
    return dict(sorted(((k, v / tot) for k, v in g.items()), key=lambda x: -x[1]))


if __name__ == "__main__":
    main()
