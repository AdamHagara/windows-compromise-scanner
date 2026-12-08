"""Output: Markdown, JSON and HTML reports."""
from __future__ import annotations

import json
from collections import Counter, defaultdict
from datetime import datetime, timezone

from . import __version__
from .model import SEVERITY_LABEL, sev_rank, technique_name, technique_tactics
from .scanner import ScanResult

SEV_ORDER = ["critical", "high", "medium", "low", "info"]
TACTIC_ORDER = ["Reconnaissance", "Resource Development", "Initial Access", "Execution", "Persistence",
                "Privilege Escalation", "Stealth", "Defense Impairment", "Defense Evasion",
                "Credential Access", "Discovery", "Lateral Movement", "Collection",
                "Command and Control", "Exfiltration", "Impact"]

ASSUMPTIONS = [
    "Verdict thresholds: COMPROMISED if 1 critical or 2 different high findings; SUSPICIOUS if 1 high or "
    "3 different medium findings. Thresholds are not calibrated against normal activity.",
    "False positive rate is unknown. The rules have not been run against a clean, normally used host.",
    "Sigma rules (SigmaHQ) run through a simplified interpreter. Correlation rules and rules with "
    "placeholders are skipped.",
    "Security 4688 fields are mapped to Sysmon names (NewProcessName to Image, etc.). For 4688, "
    "OriginalFileName is taken from the file name.",
    "MITRE ATT&CK data is from the current release (Defense Evasion split into Stealth and Defense "
    "Impairment). Revoked technique IDs are mapped to their replacements.",
]


def _group(findings):
    groups = defaultdict(list)
    for f in findings:
        groups[(f.rule_id, f.title)].append(f)
    out = []
    for (rid, title), items in groups.items():
        items.sort(key=lambda x: x.timestamp)
        sev = max(items, key=lambda x: sev_rank(x.severity)).severity
        techs = sorted({t for x in items for t in x.techniques})
        out.append({"rule_id": rid, "title": title, "severity": sev, "techniques": techs,
                    "count": len(items), "first": items[0].timestamp, "last": items[-1].timestamp,
                    "computers": sorted({x.computer for x in items if x.computer}),
                    "files": sorted({x.file for x in items}),
                    "explanation": items[0].explanation, "source": items[0].source,
                    "author": items[0].author,
                    "examples": items[:3]})
    out.sort(key=lambda g: (-sev_rank(g["severity"]), -g["count"]))
    return out


def _mitre_matrix(findings):
    """tactic -> technique -> number of findings"""
    m = defaultdict(Counter)
    for f in findings:
        for t in f.techniques:
            tactics = technique_tactics(t) or ["(unknown tactic)"]
            for ta in tactics:
                m[ta][t] += 1
    order = {t: i for i, t in enumerate(TACTIC_ORDER)}
    return sorted(m.items(), key=lambda kv: order.get(kv[0], 99))


def _sev_counts(findings):
    c = Counter(f.severity for f in findings)
    return {s: c.get(s, 0) for s in SEV_ORDER}


def _fmt_tech(t):
    return f"{t} {technique_name(t)}"


def _short(s, n=300):
    s = str(s).replace("\r", " ").replace("\n", " ⏎ ")
    return s if len(s) <= n else s[:n] + " ..."


# ---------------------------------------------------------------------------- JSON
def to_json(res: ScanResult) -> str:
    v, why = res.verdict()
    return json.dumps({
        "tool": "Windows Compromise Scanner", "version": __version__,
        "generated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "verdict": v, "verdict_reason": why,
        "model": res.model,   # model verdict and 0-100 suspicion score (None without Sigma rules)
        "summary": {"files": len(res.files), "events": res.events, "computers": dict(res.computers),
                    "first": res.first, "last": res.last, "sigma_rules": res.sigma_rules,
                    "severity_counts": _sev_counts(res.findings)},
        "coverage_notes": res.coverage_notes(),
        "channels": dict(res.channels),
        "findings": [f.to_dict() for f in res.findings],
        "errors": res.errors,
    }, ensure_ascii=False, indent=1, default=str)


# ---------------------------------------------------------------------------- Markdown
def to_markdown(res: ScanResult, max_groups: int = 200) -> str:
    v, why = res.verdict()
    sc = _sev_counts(res.findings)
    L = []
    L.append("# Windows Compromise Scanner report\n")
    L.append(f"**Verdict: {v}**  \n{why}\n")
    L.append("| | |\n|---|---|")
    L.append(f"| EVTX files | {len(res.files)} |")
    L.append(f"| Events | {res.events:,} |")
    L.append(f"| Computers | {', '.join(list(res.computers)[:10]) or '-'} |")
    L.append(f"| Time range | {res.first[:19]} to {res.last[:19]} (UTC) |")
    L.append(f"| Sigma rules | {res.sigma_rules} |")
    L.append("| Findings | " + ", ".join(f"{SEVERITY_LABEL[s]}: {sc[s]}" for s in SEV_ORDER) + " |\n")
    notes = res.coverage_notes()
    if notes:
        L.append("## Log coverage\n")
        L += [f"- {n}" for n in notes]
        L.append("")
    matrix = _mitre_matrix([f for f in res.findings if sev_rank(f.severity) >= 2])
    if matrix:
        L.append("## MITRE ATT&CK (medium and higher findings)\n")
        L.append("| Tactic | Techniques (number of findings) |\n|---|---|")
        for ta, techs in matrix:
            L.append(f"| {ta} | " + "<br>".join(f"{_fmt_tech(t)} ({n})" for t, n in techs.most_common()) + " |")
        L.append("")
    groups = _group(res.findings)
    L.append(f"## Findings ({len(groups)} rules, {len(res.findings)} hits)\n")
    for gr in groups[:max_groups]:
        src = "built-in rule" if gr["source"] == "builtin" else "Sigma"
        L.append(f"### [{SEVERITY_LABEL[gr['severity']].upper()}] {gr['title']}")
        by = f" by {gr['author']}" if gr["author"] else ""
        L.append(f"*{gr['rule_id']} · {src}{by} · {gr['count']}x · {gr['first'][:19]} to {gr['last'][:19]}*\n")
        if gr["techniques"]:
            L.append("MITRE: " + "; ".join(_fmt_tech(t) for t in gr["techniques"]) + "\n")
        L.append(gr["explanation"] + "\n")
        for ex in gr["examples"]:
            ev = "; ".join(f"`{k}`: {_short(v, 250)}" for k, v in ex.evidence.items())
            L.append(f"- {ex.timestamp[:19]} {ex.computer} (record {ex.record_id}): {ev}")
        L.append("")
    if len(groups) > max_groups:
        L.append(f"... and {len(groups) - max_groups} more rules (see the JSON report).\n")
    tl = [f for f in res.findings if sev_rank(f.severity) >= 3]
    if tl:
        L.append("## Timeline (high and critical findings)\n")
        L.append("| Time (UTC) | Severity | Finding | Detail |\n|---|---|---|---|")
        for f in sorted(tl, key=lambda x: x.timestamp)[:100]:
            det = next(iter(f.evidence.values()), "") if f.evidence else ""
            L.append(f"| {f.timestamp[:19]} | {SEVERITY_LABEL[f.severity]} | {f.title} | "
                     f"{_short(det, 120).replace('|', '/')} |")
        L.append("")
    L.append("## Assumptions and limitations\n")
    L += [f"- {a}" for a in ASSUMPTIONS]
    if res.errors:
        L.append("\n## Read errors\n")
        L += [f"- {e}" for e in res.errors]
    return "\n".join(L) + "\n"


# ---------------------------------------------------------------------------- HTML
def to_html(res: ScanResult) -> str:
    from .html_report import render
    return render(res, _group(res.findings), _mitre_matrix([f for f in res.findings if sev_rank(f.severity) >= 2]),
                  _sev_counts(res.findings), ASSUMPTIONS)
