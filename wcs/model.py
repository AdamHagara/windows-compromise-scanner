"""Shared data types: severity, finding, MITRE ATT&CK catalog."""
from __future__ import annotations

import csv
import json
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

DATA = Path(__file__).parent / "data"

SEVERITIES = ["info", "low", "medium", "high", "critical"]
SEVERITY_LABEL = {
    "info": "info",
    "low": "low",
    "medium": "medium",
    "high": "high",
    "critical": "critical",
}


def sev_rank(s: str) -> int:
    s = {"informational": "info"}.get(s, s)
    return SEVERITIES.index(s) if s in SEVERITIES else 0


@lru_cache(maxsize=1)
def mitre_catalog() -> dict[str, tuple[str, str]]:
    out = {}
    with open(DATA / "mitre_techniques.csv", newline="", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            out[row["id"]] = (row["name"], row["tactics"])
    return out


@lru_cache(maxsize=1)
def mitre_tactics() -> dict[str, str]:
    return json.loads((DATA / "mitre_tactics.json").read_text(encoding="utf-8"))


@lru_cache(maxsize=1)
def mitre_revoked() -> dict[str, str]:
    """Old technique IDs -> new ones (ATT&CK moved some techniques, e.g. T1070.001 -> T1685.005)."""
    p = DATA / "mitre_revoked.json"
    return json.loads(p.read_text(encoding="utf-8")) if p.exists() else {}


def canonical(tid: str) -> str:
    tid = tid.upper()
    seen = set()
    while tid in mitre_revoked() and tid not in seen:
        seen.add(tid)
        tid = mitre_revoked()[tid]
    return tid


def technique_name(tid: str) -> str:
    return mitre_catalog().get(tid.upper(), ("?", ""))[0]


def technique_tactics(tid: str) -> list[str]:
    t = mitre_catalog().get(tid.upper(), ("", ""))[1]
    names = mitre_tactics()
    return [names.get(x, x) for x in t.split("|") if x]


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str                # info | low | medium | high | critical
    techniques: list[str]        # MITRE ID, napr. ["T1003.001"]
    explanation: str             # why this is suspicious
    source: str                  # "builtin" | "sigma"
    timestamp: str = ""
    computer: str = ""
    file: str = ""
    record_id: object = None
    evidence: dict = field(default_factory=dict)
    author: str = ""             # Sigma rule author (the Detection Rule License asks to keep it with matches)

    def __post_init__(self):
        out = []
        for t in self.techniques:
            c = canonical(t)
            if c not in out:
                out.append(c)
        self.techniques = out

    def to_dict(self) -> dict:
        d = self.__dict__.copy()
        d["techniques"] = [
            {"id": t, "name": technique_name(t), "tactics": technique_tactics(t)}
            for t in self.techniques
        ]
        return d
