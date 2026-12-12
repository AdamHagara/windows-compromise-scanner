"""Window-level model trained on paired lab-VM runs (vm/run-pairs.sh), evaluated without leakage across sources.

    python training/window_model.py REC PROC CV_SUMMARY OUT [WINDOW_S]

Samples are 5-minute windows (50 % overlap) of the extracted records. Positives: windows of the paired attack packages
that overlap the chain (start = first process of the chain script, end = start of the collector), plus windows of every
other attack recording (noisy labels: a whole recording counts as attack). Negatives: windows of all clean machines (at most
300 per machine) and the windows of the attack packages outside the chain (ordinary admin activity, Defender scans).
Folds follow cv_summary.json: for the clean machines and attack datasets of fold f the model is trained on all other
folds. The pairs fold is evaluated leave-chain-out (train without the chain's four packages). A package or machine is scored by the
maximum window probability; thresholds are the maximum (COMPROMISED level) and the 90th percentile (UNCLEAR level) of the
out-of-fold maxima of the clean machines of the OTHER folds.
"""
import glob, json, os, pickle, random, sys
from collections import defaultdict
from pathlib import Path
import numpy as np

REC, PROC, CVS, OUT = sys.argv[1:5]
W = int(sys.argv[5]) if len(sys.argv) > 5 else 300
sys.argv = [sys.argv[0], REC, OUT]
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from training import train as T  # noqa: E402
from wcs.features import aggregate  # noqa: E402
import datetime as dt  # noqa: E402

rng = random.Random(5)


def epoch(s):
    return dt.datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()


def chain_interval(name):   # name like labvm_pairs/pair1_ransomware
    ps = []
    for f in glob.glob(f"{PROC}/labvm_pairs/{name.split('/')[1]}__*.pkl"):
        ps += pickle.load(open(f, "rb"))["procs"]
    ps = sorted(p for p in ps if p[0] >= "2026-12-12" and p[7] == "s")
    chain = [p for p in ps if any(c in p[3].lower() for c in ("ransomware.ps1", "credtheft_lateral.ps1", "recon_exfil.ps1", "lolbin_persist.ps1"))]
    col = [p for p in ps if "wcscollection" in p[3].lower()]
    if not chain or not col:
        return None
    return epoch(chain[0][0]), epoch(col[0][0])


def wins(recs, label_fn=None):
    recs = sorted((r for r in recs if r["t"]), key=lambda r: r["t"])
    if not recs:
        return []
    ts = [r["t"] for r in recs]
    import bisect
    out, t = [], ts[0]
    while t <= ts[-1]:
        a, b = bisect.bisect_left(ts, t), bisect.bisect_left(ts, t + W)
        if b > a:
            out.append((t, t + W, recs[a:b]))
        t += W / 2
    return out


def main():
    attacks, machines, vm = T.load()
    summ = json.load(open(CVS))
    gfold = {f["attack_test"]: f["fold"] for f in summ["folds"]}
    mfold = {m: f["fold"] for f in summ["folds"] for m in f["clean_test"]}
    S = []   # (fold, kind, origin, chain, label, recs)
    for g, lst in attacks.items():
        for name, recs, n in lst:
            if g == "Lab-VM pairs":
                iv = chain_interval(name)
                if iv is None:
                    print("no interval", name); continue
                chain = name.split("_", 1)[1]
                for a, b, r in wins(recs):
                    S.append((gfold[g], "pair", name, chain, int(b > iv[0] and a < iv[1]), r))
            else:
                ws = wins(recs)
                if len(ws) > 12:
                    ws = rng.sample(ws, 12)
                for a, b, r in ws:
                    S.append((gfold[g], "attack", name, "", 1, r))
    for m, v in machines.items():
        if m not in mfold:
            continue
        ws = wins(v["records"])
        if len(ws) > 300:
            ws = rng.sample(ws, 300)
        for a, b, r in ws:
            S.append((mfold[m], "clean", m, "", 0, r))
    print(len(S), "windows;", sum(s[4] for s in S), "positive;", sum(s[1] == "pair" and s[4] for s in S), "pair positives", flush=True)
    import multiprocessing as mp
    T._FEAT["samples"], T._FEAT["ctx"] = [(0, 0, s[5]) for s in S], {}
    with mp.get_context("fork").Pool(int(os.environ.get("WORKERS", "8"))) as pool:
        X = np.array(pool.map(T._feat_one, range(len(S)), chunksize=32), dtype=np.float32)
    y = np.array([s[4] for s in S])
    fold = np.array([s[0] for s in S]); kind = np.array([s[1] for s in S])
    chain = np.array([s[3] for s in S]); origin = np.array([s[2] for s in S])
    # weights: each (kind-group) pair of classes balanced; pair positives upweighted to equal the other attack windows
    def fit(mask):
        yy = y[mask]
        w = np.where(yy == 1, 0.5 / max((yy == 1).sum(), 1), 0.5 / max((yy == 0).sum(), 1))
        return T.make_model().fit(X[mask], yy, sample_weight=w * len(yy))
    P = np.zeros(len(S))
    for f in sorted(set(fold)):
        tr = fold != f
        if f == gfold["Lab-VM pairs"]:
            for c in sorted(set(chain[kind == "pair"])):   # leave-chain-out inside the pairs fold
                te = (fold == f) & ((chain == c) | (kind == "clean"))
                m = fit((fold != f) | ((fold == f) & (chain != c) & (kind == "pair")))
                P[te & ((chain == c) | (kind == "clean"))] = m.predict_proba(X[te])[:, 1]
        else:
            m = fit(tr)
            te = fold == f
            P[te] = m.predict_proba(X[te])[:, 1]
        print("fold", f, "done", flush=True)
    res = defaultdict(float)
    for o, p in zip(origin, P):
        res[o] = max(res[o], p)
    info = {o: (k, f, c) for o, k, f, c in zip(origin, kind, fold, chain)}
    pickle.dump({"res": dict(res), "info": info, "P": P, "y": y, "kind": kind, "origin": origin, "fold": fold, "chain": chain}, open(Path(OUT) / "window_scores.pkl", "wb"))
    clean = {o: (v, info[o][1]) for o, v in res.items() if info[o][0] == "clean"}
    print("clean window-max:", sorted(round(v[0], 3) for v in clean.values()))
    for o, v in sorted(res.items()):
        if info[o][0] == "pair":
            print("pair", o, round(v, 3))
    # thresholds per fold from clean machines of other folds
    def thr(f, q):
        vals = [v for o, (v, ff) in clean.items() if ff != f]
        return max(vals) if q == 1 else float(np.quantile(vals, 0.9))
    for q, name in ((0, "UNCLEAR(p90)"), (1, "COMPROMISED(max)")):
        hit_pairs = sum(1 for o, v in res.items() if info[o][0] == "pair" and v >= thr(info[o][1], q))
        hit_att = sum(1 for o, v in res.items() if info[o][0] == "attack" and v >= thr(info[o][1], q))
        fp = [o for o, (v, f) in clean.items() if v >= thr(f, q)]
        print(f"{name}: pair packages {hit_pairs}/{sum(1 for o in res if info[o][0]=='pair')}, other attack recordings {hit_att}/{sum(1 for o in res if info[o][0]=='attack')}, clean machines flagged {len(fp)}/{len(clean)} {fp}")
    from sklearn.metrics import roc_auc_score
    m = kind == "pair"
    print("pair-window AUC (leave-chain-out):", round(roc_auc_score(y[m], P[m]), 3))


if __name__ == "__main__":
    main()
