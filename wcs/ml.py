"""Compromise model: gradient-boosted trees, evaluated in pure Python (no numpy/scikit-learn at runtime).

The model file (wcs/data/model.json) is produced by training/train.py. It holds the feature names, the
trees and the decision threshold. Every tree node is [feature, threshold, left, right, missing_left];
a leaf is [-1, 0, 0, 0, value]. Score = sigmoid(baseline + sum of leaf values).
"""
from __future__ import annotations

import json
import math
from functools import lru_cache
from pathlib import Path

from .features import FEATURE_NAMES, aggregate

MODEL_PATH = Path(__file__).parent / "data" / "model.json"


@lru_cache(maxsize=1)
def load_model(path: str | None = None) -> dict:
    m = json.loads(Path(path or MODEL_PATH).read_text(encoding="utf-8"))
    if m.get("format") != "wcs-gbt-1":
        raise ValueError("unknown model format")
    if m["features"] != FEATURE_NAMES:
        raise ValueError("model was trained with a different feature set; retrain it")
    if m.get("cmd"):
        m["cmd"]["w"] = {int(k): v for k, v in m["cmd"]["w"].items()}
    return m


def context(m) -> dict:
    return {"common_rules": set(m.get("common_rules", [])),
            "common_pairs": set(m["common_pairs"]) if m.get("common_pairs") is not None else None}


def _tree(t, x) -> float:
    i = 0
    while True:
        f, thr, left, right, extra = t[i]
        if f < 0:
            return extra
        v = x[f]
        if v != v:  # NaN
            i = left if extra else right
        else:
            i = left if v <= thr else right


def raw_score(x, model=None) -> float:
    m = model or load_model()
    return m["baseline"] + sum(_tree(t, x) for t in m["trees"])


def probability(x, model=None) -> float:
    return 1.0 / (1.0 + math.exp(-raw_score(x, model)))


def contributions(x, model=None, top=8):
    """Rough per-feature attribution: change in raw score along each tree's decision path (Saabas)."""
    m = model or load_model()
    contrib = [0.0] * len(x)
    for t in m["trees"]:
        # expected value of a node = mean of its leaves (unweighted, good enough for ranking)
        exp = {}

        def ev(i):
            if i in exp:
                return exp[i]
            f, thr, left, right, extra = t[i]
            exp[i] = extra if f < 0 else (ev(left) + ev(right)) / 2
            return exp[i]

        i = 0
        while True:
            f, thr, left, right, extra = t[i]
            if f < 0:
                break
            nxt = left if (x[f] <= thr) else right
            contrib[f] += ev(nxt) - ev(i)
            i = nxt
    names = m["features"]
    ranked = sorted(((names[i], x[i], c) for i, c in enumerate(contrib) if abs(c) > 1e-6),
                    key=lambda z: -abs(z[2]))
    return ranked[:top]


def _logit(p: float) -> float:
    p = min(max(p, 1e-9), 1 - 1e-9)
    return math.log(p / (1 - p))


def display_score(p: float, t_unclear: float, t_comp: float) -> float:
    """Suspicion score 0-100 for people. The raw model output is not a probability: clean machines often score
    0.99 because the training attacks are short, dense lab captures. This monotone mapping (in logit space) puts
    the UNCLEAR threshold at 50 and the COMPROMISED threshold at 90, so 50+ means "review" and 90+ means
    "above every clean machine seen in validation". Verdicts do not change."""
    z, zu, zc = _logit(p), _logit(t_unclear), _logit(t_comp)
    if z < zu:
        lo = zu - 8.0                       # about 3e-4 of the UNCLEAR odds -> 0
        return round(max(0.0, 50.0 * (z - lo) / (zu - lo)), 1)
    if z < zc:
        return round(50.0 + 40.0 * (z - zu) / max(zc - zu, 1e-6), 1)
    return round(min(100.0, 90.0 + 10.0 * (z - zc) / 4.0), 1)


_GUNS = None


def smoking_guns() -> dict:
    """Sigma rule id -> title for rules that are direct evidence of an attack (wcs/data/smoking_guns.json)."""
    global _GUNS
    if _GUNS is None:
        import json
        from pathlib import Path
        p = Path(__file__).with_name("data") / "smoking_guns.json"
        _GUNS = json.loads(p.read_text(encoding="utf-8"))["rules"] if p.exists() else {}
    return _GUNS


def gun_hits(records) -> list[str]:
    guns = smoking_guns()
    found = []
    for r in records:
        for h in r.get("h", ()):
            rid = h[1][6:] if str(h[1]).startswith("SIGMA:") else None
            if rid in guns and guns[rid] not in found:
                found.append(guns[rid])
    return found


# Fewer process-creation events (Sysmon 1 + Security 4688) than this and the log cannot show an attack: the shortest
# clean machine in validation has 45, the three attacked hosts below it have 12-18 (training/coverage_eval.py).
MIN_PROCESS_EVENTS = 25


def assess(records, model=None) -> dict:
    """Model verdict for all records of one machine."""
    m = model or load_model()
    from .cmdline import score_records
    score_records(records, m.get("cmd"))
    x = aggregate(records, context(m))
    p = probability(x, m)
    t_unclear = m["threshold"]
    t_comp = m.get("threshold_compromised", t_unclear)
    if p >= t_comp:
        verdict = "COMPROMISED"
    elif p >= t_unclear:
        verdict = "UNCLEAR"
    else:
        verdict = "NO SIGNS OF COMPROMISE"
    score = display_score(p, t_unclear, t_comp)
    # A hack tool or credential-theft rule is direct evidence: it lifts the verdict one step (never from
    # nothing straight to COMPROMISED, so one noisy rule alone cannot condemn a clean machine).
    guns = gun_hits(records)
    if guns and verdict == "UNCLEAR":
        verdict, score = "COMPROMISED", max(score, 90.0)
    elif guns and verdict == "NO SIGNS OF COMPROMISE":
        verdict, score = "UNCLEAR", max(score, 50.0)
    n_proc = sum(1 for r in records if "proc" in r.get("f", ()))
    short = n_proc < MIN_PROCESS_EVENTS
    if short and verdict == "NO SIGNS OF COMPROMISE":
        verdict, score = "UNCLEAR", max(score, 50.0)
    return {"insufficient_audit": short, "n_process_events": n_proc, "probability": p, "score": score, "threshold": t_unclear, "threshold_compromised": t_comp, "verdict": verdict,
            "compromised": verdict == "COMPROMISED", "smoking_guns": guns, "top_features": contributions(x, m)}


VERDICT_TEXT = {
    "COMPROMISED": "The model scores this machine above every clean machine it was validated on. Treat it as "
                   "compromised until the findings are explained.",
    "UNCLEAR": "Some signs that also occur on clean machines (software installs, admin work). Review the findings; "
               "this is not a statement that the machine is compromised.",
    "NO SIGNS OF COMPROMISE": "The model found no pattern typical of an attack. Depends on log coverage.",
}
