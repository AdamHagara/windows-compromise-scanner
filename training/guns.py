"""Smoking-gun Sigma rules: candidates from the Sigma rule set, final list after removing rules seen on clean data.

A candidate is a Windows Sigma rule that is direct evidence of an attack tool or credential theft:
  - level critical, or
  - level high and (a hack-tool / credential-theft title, or an ATT&CK credential-access tag)
Status deprecated/unsupported rules are skipped.

    python training/guns.py candidates SIGMA_RULES_DIR training/gun_candidates.json
    python training/guns.py finalize training/gun_candidates.json OUTDIR/cv_predictions.csv wcs/data/smoking_guns.json

finalize drops every candidate that fired on any clean machine in the training data (the "guns" column of the
benign_full rows that train.py writes).
"""
from __future__ import annotations

import csv
import json
import re
import sys
from pathlib import Path

import yaml

TITLE_RE = re.compile(
    r"hacktool|hack tool|mimikatz|cobalt ?strike|empire|metasploit|meterpreter|sliver|covenant|brute ratel|"
    r"impacket|rubeus|kekeo|sharp(hound|dump|katz|up|view|wmi|exec|chrome)|bloodhound|lazagne|pypykatz|nanodump|"
    r"dumpert|safetykatz|procdump.*lsass|lsass.*(dump|access|memory)|credential (dump|theft|access)|"
    r"dcsync|dcshadow|kerberoast|golden ticket|silver ticket|pass[- ]the[- ](hash|ticket)|"
    r"ntds\.dit|sam (hive|database)|hashdump|secretsdump|wce\b|gsecdump|pwdump|"
    r"shadow ?cop(y|ies) (delet|remov)|ransom|psexec.*(remcom|paexec|csexec)|"
    r"potato|printnightmare|zerologon|petitpotam|nopac|webshell", re.I)


def candidates(sigma_dir: str, out: str) -> None:
    sel = {}
    for f in sorted(Path(sigma_dir).rglob("*.yml")):
        try:
            for d in yaml.safe_load_all(f.read_text(encoding="utf-8", errors="replace")):
                if not isinstance(d, dict) or "id" not in d:
                    continue
                if str(d.get("status", "")).lower() in ("deprecated", "unsupported"):
                    continue
                lvl = str(d.get("level", "")).lower()
                title = str(d.get("title", ""))
                tags = [str(t).lower() for t in d.get("tags") or []]
                cred = "attack.credential-access" in tags or "attack.credential_access" in tags
                if lvl == "critical" or (lvl == "high" and (TITLE_RE.search(title) or cred)):
                    sel[str(d["id"])] = title
        except yaml.YAMLError:
            continue
    Path(out).write_text(json.dumps(dict(sorted(sel.items())), indent=1))
    print(len(sel), "candidates")


def clean_hits(pred_csv: str) -> dict[str, set[str]]:
    """Machine -> candidate rule ids that fired on it (benign_full rows)."""
    out = {}
    with open(pred_csv) as fh:
        for r in csv.DictReader(fh):
            if r["type"] == "benign_full":
                out[r["origin"]] = set(filter(None, r.get("guns", "").split(";")))
    return out


def finalize(cand_json: str, pred_csv: str, out: str) -> None:
    cand = json.loads(Path(cand_json).read_text())
    hit = set().union(*clean_hits(pred_csv).values())
    rules = {k: v for k, v in cand.items() if k not in hit}
    doc = {"about": "Sigma rules treated as direct evidence of an attack (hack tools, credential theft, Cobalt "
                    "Strike/Empire, shadow-copy deletion, ...): Sigma level critical, or high with a hack-tool or "
                    "credential-theft title or an ATT&CK credential-access tag (training/guns.py). Rules that "
                    "fired on any clean training machine are left out. A hit moves the verdict to at least "
                    "UNCLEAR, and to COMPROMISED when the model score is already UNCLEAR or higher.",
           "excluded_clean_hits": sorted(cand[k] for k in hit if k in cand),
           "rules": dict(sorted(rules.items()))}
    Path(out).write_text(json.dumps(doc, indent=1))
    print(len(rules), "rules,", len(hit), "dropped for clean hits")


if __name__ == "__main__":
    {"candidates": candidates, "finalize": finalize}[sys.argv[1]](*sys.argv[2:])
