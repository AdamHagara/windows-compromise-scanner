"""Command-line model: logistic regression over hashed character n-grams of normalized command lines.

Each process start (Sysmon 1 / Security 4688) gets a score 0-1 for "looks like the command lines in attack
recordings rather than those on clean machines". The host model uses the strongest scores as features, so one
malicious command line is not diluted by weeks of normal activity. Pure Python at scan time: the model file
holds the non-zero weights of 2^18 hashed n-gram buckets.
"""
from __future__ import annotations

import math
import zlib

BUCKETS = 1 << 18
NGRAMS = (3, 4, 5)


def ngram_ids(text: str) -> list[int]:
    """Distinct hashed character n-grams of the text (with spaces at both ends)."""
    t = f" {text} "
    out = set()
    for n in NGRAMS:
        for i in range(len(t) - n + 1):
            out.add(zlib.crc32(t[i:i + n].encode("utf-8", "replace")) & (BUCKETS - 1))
    return sorted(out)


def score(text: str, model: dict) -> float:
    ids = ngram_ids(text)
    if not ids:
        return 0.0
    w = model["w"]
    z = model["b"] + sum(w.get(i, 0.0) for i in ids) / math.sqrt(len(ids))
    return 1.0 / (1.0 + math.exp(-max(min(z, 50.0), -50.0)))


def score_records(records, model: dict | None, cache: dict | None = None) -> None:
    """Set r["cs"] (command-line score) on every record with a command line."""
    if not model:
        return
    cache = {} if cache is None else cache
    for r in records:
        cl = r["k"].get("cl")
        if cl is None:
            continue
        s = cache.get(cl)
        if s is None:
            s = cache[cl] = score(cl, model)
        r["cs"] = s


# --- training (needs numpy/scipy/scikit-learn; not used by the scanner) ---------------------------------
def matrix(texts):
    """Sparse n-gram matrix (rows = texts), built once and reused for every fit."""
    import numpy as np
    from scipy.sparse import csr_matrix
    indptr, cols, vals = [0], [], []
    for t in texts:
        ids = ngram_ids(t)
        cols += ids
        vals += [1.0 / math.sqrt(len(ids))] * len(ids) if ids else []
        indptr.append(len(cols))
    return csr_matrix((np.asarray(vals, dtype=np.float32), np.asarray(cols, dtype=np.int32),
                       np.asarray(indptr, dtype=np.int64)), shape=(len(texts), BUCKETS))


def fit(X, labels, weights=None, C=1.0) -> dict:
    import numpy as np
    from sklearn.linear_model import LogisticRegression
    clf = LogisticRegression(C=C, max_iter=300, solver="liblinear")
    clf.fit(X, np.asarray(labels), sample_weight=None if weights is None else np.asarray(weights))
    coef = clf.coef_[0]
    nz = np.nonzero(np.abs(coef) > 1e-4)[0]
    return {"format": "wcs-cmd-1", "b": float(clf.intercept_[0]),
            "w": {int(i): round(float(coef[i]), 5) for i in nz}, "_coef": coef}


def predict(X, model) -> "np.ndarray":
    import numpy as np
    z = X @ model["_coef"] + model["b"]
    return 1.0 / (1.0 + np.exp(-np.clip(z, -50, 50)))
