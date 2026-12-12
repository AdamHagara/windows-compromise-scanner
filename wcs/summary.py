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
    (30, "Most likely clean", "Nothing points clearly to an attack. A few entries are a little unusual; they "
                              "usually come from updates, software installs or admin tools. Look at them only if "
                              "you don't recognise them.", "ok"),
    (0, "No signs of compromise", "Your computer looks clean: nothing in the logs points to an attack. Below are "
                                  "the few most unusual entries, which are almost always harmless.", "ok"),
]
BAND_HELP = ("Bands: 0-29 no signs, 30-49 most likely clean, 50-69 suspicious, 70-89 highly suspicious, 90-100 compromised. "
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
        if m.get("insufficient_audit"):
            lead += (f" Insufficient audit data: only {m['n_process_events']} process-creation events (Sysmon 1 or 4688) "
                     "were logged, too few to show an attack. Enable process-creation auditing and scan again.")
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


CALM_TOP = 3
MORE_MAX = 100   # findings behind "Show more" (medium and up)
CALM_TITLE = "Worth a look (most likely harmless)"


def calm(res) -> bool:
    """True when the model sees no real danger (score below 50, no smoking guns): the result should reassure,
    and only the few most unusual findings are shown."""
    m = res.model
    return bool(m) and m["score"] < 50 and not m.get("smoking_guns")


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
    quiet = calm(res)
    k = CALM_TOP if quiet else n_top
    ranked = top_findings(groups, k + MORE_MAX)   # first k shown, the rest behind "Show more"
    return {
        "calm": quiet, "top_title": CALM_TITLE if quiet else "Top findings",
        "label": label, "advice": adv, "score": score, "tone": tone, "smoking_guns": guns,
        "rules_only": not res.model,
        "host": hosts[0] if len(hosts) == 1 else f"{len(hosts)} hosts" if hosts else "no events",
        "hosts": hosts, "events": res.events, "files": len(res.files),
        "first": res.first, "last": res.last,
        "sev_counts": _sev_counts(res.findings), "rules_matched": len(groups),
        "top": ranked[:k], "more": ranked[k:],
        "coverage_notes": res.coverage_notes(),
    }
