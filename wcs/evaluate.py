"""Detection coverage on the EVTX-ATTACK-SAMPLES dataset.

Every .evtx file in the dataset records one simulated attack and sits in a folder named after a
MITRE ATT&CK tactic. Each file is scanned on its own, as if it were one machine.

Measured:
  - detected: the file has at least one finding of severity medium or higher
  - tactic match: at least one such finding has a technique that belongs to the folder's tactic
The dataset contains only attacks, so it cannot measure the false positive rate.
"""
from __future__ import annotations

import csv
import sys
from collections import Counter, defaultdict
from pathlib import Path

from .model import sev_rank, technique_tactics
from .scanner import scan

# ATT&CK split Defense Evasion into Stealth and Defense Impairment
TACTIC_ALIASES = {"Defense Evasion": {"Defense Evasion", "Stealth", "Defense Impairment"}}


def evaluate(dataset: Path, sigma_engine, out: Path):
    out.mkdir(parents=True, exist_ok=True)
    files = sorted(dataset.rglob("*.evtx"))
    rows = []
    rule_hits = Counter()
    for i, f in enumerate(files):
        rel = f.relative_to(dataset)
        tactic = rel.parts[0] if len(rel.parts) > 1 else "Other"
        print(f"\r[i] {i + 1}/{len(files)} {f.name[:60]:60}", end="", file=sys.stderr)
        res = scan([f], sigma_engine)
        sig = [x for x in res.findings if sev_rank(x.severity) >= 2]
        b = [x for x in sig if x.source == "builtin"]
        s = [x for x in sig if x.source == "sigma"]
        want = TACTIC_ALIASES.get(tactic, {tactic})
        tactic_ok = any(set(technique_tactics(t)) & want for x in sig for t in x.techniques)
        for rid in {(x.rule_id, x.title) for x in sig}:
            rule_hits[rid] += 1
        top = max(sig, key=lambda x: sev_rank(x.severity)) if sig else None
        rows.append({
            "tactic": tactic, "file": str(rel), "events": res.events,
            "verdict": res.verdict()[0],
            "detected": int(bool(sig)), "detected_builtin": int(bool(b)), "detected_sigma": int(bool(s)),
            "tactic_match": int(tactic_ok),
            "max_severity": top.severity if top else "",
            "top_finding": top.title if top else "",
            "builtin_rules": ";".join(sorted({x.rule_id for x in b})),
            "sigma_rules": len({x.rule_id for x in s}),
        })
    print(file=sys.stderr)
    with open(out / "evaluation.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    md = _summary(rows, rule_hits, sigma_engine is not None)
    (out / "evaluation.md").write_text(md, encoding="utf-8")
    print(md)


def _pct(a, b):
    return f"{100 * a / b:.0f} %" if b else "-"


def _summary(rows, rule_hits, with_sigma):
    by = defaultdict(list)
    for r in rows:
        by[r["tactic"]].append(r)
    L = ["# Evaluation on EVTX-ATTACK-SAMPLES\n",
         "Detected = at least one finding of severity medium or higher. Tactic match = at least one such "
         "finding has a MITRE technique from the tactic the dataset filed the sample under.\n",
         "| Tactic | Files | Built-in rules | Sigma | Combined | Tactic match | Verdict COMPROMISED |",
         "|---|---|---|---|---|---|---|"]
    tot = Counter()
    for t in sorted(by):
        rs = by[t]
        n = len(rs)
        b = sum(r["detected_builtin"] for r in rs)
        s = sum(r["detected_sigma"] for r in rs)
        d = sum(r["detected"] for r in rs)
        m = sum(r["tactic_match"] for r in rs)
        c = sum(r["verdict"] == "COMPROMISED" for r in rs)
        tot.update(n=n, b=b, s=s, d=d, m=m, c=c)
        L.append(f"| {t} | {n} | {_pct(b, n)} | {_pct(s, n) if with_sigma else '-'} | {_pct(d, n)} | "
                 f"{_pct(m, n)} | {_pct(c, n)} |")
    L.append(f"| **Total** | **{tot['n']}** | **{_pct(tot['b'], tot['n'])}** | "
             f"**{_pct(tot['s'], tot['n']) if with_sigma else '-'}** | **{_pct(tot['d'], tot['n'])}** | "
             f"**{_pct(tot['m'], tot['n'])}** | **{_pct(tot['c'], tot['n'])}** |\n")
    L.append("## Most frequent rules (number of files)\n")
    for (rid, title), n in rule_hits.most_common(25):
        L.append(f"- {n}x {title} ({rid})")
    miss = [r for r in rows if not r["detected"]]
    L.append(f"\n## Missed files ({len(miss)})\n")
    for r in miss:
        L.append(f"- {r['file']} ({r['events']} events)")
    return "\n".join(L) + "\n"
