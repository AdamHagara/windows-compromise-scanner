"""Process-edge scoring (ProblemChild style), evaluated leave-source-out with nested thresholds.

    python training/chains.py UNITS_PKL OUTDIR_WITH_cv_predictions [K]

Edge = unique normalised (parent > command line) of one recording. A hashed linear model scores each edge from the
parent/child names, command-line tokens and bigrams; weak labels: every edge of an attack recording 1, of a clean
machine 0 (edges seen on clean machines cancel out in the weights). Host score = mean of the K highest edge scores
(host_top) or the best logon session's top-K mean (sess_top). Folds as in train.py (cv_summary.json). The UNCLEAR
threshold of a held-out fold is the 95th percentile of the inner leave-one-fold-out scores of the training clean
machines, COMPROMISED threshold their maximum, so thresholds never see the held-out fold.
"""
import csv, json, os, pickle, re, sys
from collections import defaultdict
from pathlib import Path
import numpy as np
from scipy import sparse
from sklearn.feature_extraction import FeatureHasher
from sklearn.linear_model import LogisticRegression

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from wcs.features import cmd_norm  # noqa: E402

TOK = re.compile(r"[a-z][a-z0-9_.\-]{1,29}")
H = FeatureHasher(n_features=2 ** 19, input_type="string", alternate_sign=False)
USERDIR = ("\\users\\", "\\temp\\", "\\appdata\\", "\\programdata\\", "\\public\\")


def edge_tokens(parent, child, cmd, user, integ):
    c = cmd.lower()
    t = [f"p:{parent}", f"c:{child}", f"pc:{parent}>{child}"]
    if os.environ.get("CHAIN_NOCP"):
        t = []
    toks = TOK.findall(c)[:60]
    t += [f"t:{x}" for x in toks] + [f"b:{a}_{b}" for a, b in zip(toks, toks[1:])]
    if not os.environ.get("CHAIN_NOCP"):
        t += [f"cp:{child}:{x}" for x in toks[1:12]]
    if any(d in c for d in USERDIR):
        t.append("f:userdir")
    if len(cmd) > 200:
        t.append("f:long")
    if "-enc" in c or "frombase64" in c:
        t.append("f:b64")
    if user in ("system", "nt authority\\system") or user.endswith("\\system"):
        t.append("f:system")
    if integ:
        t.append(f"i:{integ.lower()[:8]}")
    return t


def unit_edges(u):
    src = "s" if any(p[7] == "s" for p in u["procs"]) else "w"
    seen, rows = set(), []
    for t, img, par, cmd, user, lid, integ, s in u["procs"]:
        if s != src:
            continue
        key = cmd_norm(cmd, img, par)
        if key in seen:
            continue
        seen.add(key)
        rows.append((edge_tokens(par, img, cmd, user, integ), lid))
    return rows


def build(units):
    for u in units:
        rows = unit_edges(u)
        u["X"] = H.transform([r[0] for r in rows]) if rows else sparse.csr_matrix((0, 2 ** 19))
        u["lid"] = np.array([r[1] for r in rows])
        u["procs"] = None
    return units


def fit(train):
    X = sparse.vstack([u["X"] for u in train]).tocsr()
    y = np.concatenate([np.full(u["X"].shape[0], u["label"]) for u in train])
    # each unit weighs by 1/sqrt(edges): long clean machines must not drown the many tiny attack recordings
    w = np.concatenate([np.full(u["X"].shape[0], 1 / np.sqrt(max(u["X"].shape[0], 1))) for u in train])
    w = w * np.where(y == 1, w[y == 0].sum() / max(w[y == 1].sum(), 1e-9), 1.0)
    clf = LogisticRegression(C=float(os.environ.get("CHAIN_C", "0.3")), max_iter=300, solver="liblinear")
    clf.fit(X, y, sample_weight=w)
    return clf


def score(clf, u, k):
    if u["X"].shape[0] == 0:
        return 0.0, 0.0
    p = clf.predict_proba(u["X"])[:, 1]
    top = float(np.sort(p)[-k:].mean())
    best = 0.0
    for lid in np.unique(u["lid"]):
        ps = p[u["lid"] == lid]
        best = max(best, float(np.sort(ps)[-k:].mean()))
    return top, best


def main(units_pkl, out, k=3):
    units = build(pickle.load(open(units_pkl, "rb")))
    folds = sorted({u["fold"] for u in units})
    # restrict: train on all attack recordings; evaluate whole hosts + clean machines
    S = {}   # (name) -> (host_top, sess_top) out-of-fold
    thr = {}
    for f in folds:
        tr = [u for u in units if u["fold"] != f]
        te = [u for u in units if u["fold"] == f and u["whole"]]
        clf = fit(tr)
        for u in te:
            S[u["name"]] = score(clf, u, k)
        inner = []
        for g in folds:
            if g == f:
                continue
            clf2 = fit([u for u in units if u["fold"] not in (f, g)])
            inner += [score(clf2, u, k) for u in units if u["fold"] == g and u["label"] == 0]
        a = np.array(inner)
        thr[f] = (np.quantile(a, 0.95, axis=0), a.max(axis=0))
        print("fold", f, "thr95", thr[f][0].round(3), "max", thr[f][1].round(3), flush=True)
    pickle.dump({"S": S, "thr": thr}, open(Path(out) / os.environ.get("CHAIN_OUT", "chain_scores.pkl"), "wb"))
    return units, S, thr


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], int(sys.argv[3]) if len(sys.argv) > 3 else 3)
