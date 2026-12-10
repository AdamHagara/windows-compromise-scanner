"""Short result summary shared by the window, the HTML report and the PDF: verdict, score band,
severity counts and the few findings to look at first."""
from __future__ import annotations

import re

from .advice import advice
from .model import sev_rank

SEV_ORDER = ["critical", "high", "medium", "low", "info"]

# Bands of the 0-100 suspicion score. The model verdicts stay at 50 (UNCLEAR) and 90 (COMPROMISED).
# (lower bound, name, advice, tone) - tone picks the colour: bad, warn, ok
BANDS = [
    (90, "Compromised", "Above every clean machine seen in validation. Treat this computer as compromised "
                        "until the findings are explained.", "bad"),
    (70, "Highly suspicious", "Close to the scores of real attacks. Go through the critical and high findings "
                              "now.", "bad"),
    (50, "Suspicious", "Signs that also occur on clean machines, such as software installs and admin work. "
                       "Review the findings.", "warn"),
    (30, "Low suspicion", "A few signs that are common on clean machines. Check the findings only if something "
                          "looks unfamiliar.", "ok"),
    (0, "No signs of compromise", "No pattern typical of an attack. This depends on log coverage; see Missing "
                                  "logs below.", "ok"),
]
BAND_HELP = ("Bands: 0-29 no signs, 30-49 low, 50-69 suspicious, 70-89 highly suspicious, 90-100 compromised. "
             "The score is not a probability.")


def band(score: float) -> tuple[str, str]:
    """(name, advice) for a suspicion score."""
    for lo, name, text, _ in BANDS:
        if score >= lo:
            return name, text
    return BANDS[-1][1], BANDS[-1][2]


def band_tone(score: float) -> str:
    for lo, _, _, tone in BANDS:
        if score >= lo:
            return tone
    return "ok"


def score_text(m: dict) -> str:
    """Suspicion score 0-100 (wcs.ml.display_score): 50 = review, 90 = compromised. Not a probability."""
    return f"{int(m['score'])}/100"   # rounded down, so the shown number never crosses a band edge


def verdict(res) -> tuple[str, str, bool]:
    """(headline, lead text, red?) - the long form used at the top of the PDF."""
    if res.model:
        m = res.model
        label, adv = band(m["score"])
        lead = f"Suspicion score {score_text(m)}. {BAND_HELP} {adv}"
        if m.get("smoking_guns"):
            lead += " Direct evidence of attack tools: " + "; ".join(m["smoking_guns"][:5]) + "."
        return f"{label}: {score_text(m)}", lead, m["score"] >= 90
    v, why = res.verdict()
    return v.capitalize(), why, v == "COMPROMISED"


def one_line(text: str, n: int = 150) -> str:
    """First sentence of a rule description, cut to n characters."""
    s = " ".join(str(text or "").split())
    m = re.match(r"(.+?[.!?])(\s|$)", s)
    if m and len(m.group(1)) >= 25:
        s = m.group(1)
    return s if len(s) <= n else s[:n - 1].rsplit(" ", 1)[0] + "…"


def top_findings(groups, n: int = 5, min_rank: int = 2) -> list[dict]:
    """The n most severe rule groups (medium and up), one line each: what was seen and what to do."""
    out = []
    for g in groups:   # sorted by severity, then hits
        if sev_rank(g["severity"]) < min_rank or len(out) >= n:
            break
        out.append({"rule_id": g["rule_id"], "title": g["title"], "severity": g["severity"], "count": g["count"],
                    "why": one_line(g["explanation"]), "todo": one_line(advice(g["techniques"]), 170),
                    "advice": advice(g["techniques"])})
    return out


def summarize(res, groups=None, n_top: int = 5) -> dict:
    """Everything the short result view needs, as plain data."""
    from .report import _group, _sev_counts
    groups = _group(res.findings) if groups is None else groups
    hosts = list(res.computers)
    if res.model:
        m = res.model
        label, adv = band(m["score"])
        score, tone = int(m["score"]), band_tone(m["score"])
        guns = list(m.get("smoking_guns") or [])
    else:
        v, adv = res.verdict()
        label, score, guns = v.capitalize(), None, []
        tone = {"COMPROMISED": "bad", "SUSPICIOUS": "warn"}.get(v, "ok")
    return {
        "label": label, "advice": adv, "score": score, "tone": tone, "smoking_guns": guns,
        "rules_only": not res.model,
        "host": hosts[0] if len(hosts) == 1 else f"{len(hosts)} hosts" if hosts else "no events",
        "hosts": hosts, "events": res.events, "files": len(res.files),
        "first": res.first, "last": res.last,
        "sev_counts": _sev_counts(res.findings), "rules_matched": len(groups),
        "top": top_findings(groups, n_top),
        "coverage_notes": res.coverage_notes(),
    }
