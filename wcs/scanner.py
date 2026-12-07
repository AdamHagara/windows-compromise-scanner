"""Ties together the parser, the built-in rules and the Sigma rules into one scan."""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field

from .features import event_record
from .model import Finding, sev_rank
from .parser import find_evtx, iter_file
from .rules import SYSMON, BuiltinEngine

VERDICT_TEXT = {
    "COMPROMISED": "Treat the host as compromised until each finding is explained.",
    "SUSPICIOUS": "Review the findings by hand.",
    "LOW RISK": "Probably administration. Check the findings briefly.",
    "NO SIGNS OF ATTACK": "No rule matched. Check the missing logs, if any.",
}


@dataclass
class ScanResult:
    findings: list[Finding] = field(default_factory=list)
    files: list[str] = field(default_factory=list)
    events: int = 0
    channels: Counter = field(default_factory=Counter)
    computers: Counter = field(default_factory=Counter)
    first: str = ""
    last: str = ""
    sigma_rules: int = 0
    errors: list[str] = field(default_factory=list)
    eids: set = field(default_factory=set)
    records: list = field(default_factory=list)   # compact per-event records for the model
    model: dict | None = None                     # model assessment (wcs.ml.assess)

    def verdict(self) -> tuple[str, str]:
        """Heuristic verdict from the distinct rules that fired."""
        crit = {f.rule_id for f in self.findings if f.severity == "critical"}
        high = {f.rule_id for f in self.findings if f.severity == "high"}
        med = {f.rule_id for f in self.findings if f.severity == "medium"}
        if crit or len(high) >= 2:
            v = "COMPROMISED"
        elif high or len(med) >= 3:
            v = "SUSPICIOUS"
        elif med:
            v = "LOW RISK"
        else:
            v = "NO SIGNS OF ATTACK"
        parts = [f"{len(x)} {name}" for x, name in ((crit, "critical"), (high, "high"), (med, "medium")) if x]
        if parts:
            n = len(crit) + len(high) + len(med)
            joined = parts[0] if len(parts) == 1 else ", ".join(parts[:-1]) + " and " + parts[-1]
            lead = f"{joined} rule{'s' if n != 1 else ''} matched. "
        else:
            lead = ""
        return v, lead + VERDICT_TEXT[v]

    def coverage_notes(self) -> list[str]:
        """Which important log sources are missing, and what that hides."""
        notes = []
        ch = self.channels
        if not ch.get(SYSMON):
            notes.append("Sysmon log missing. Not visible: LSASS access, registry changes, file writes, network "
                         "connections, code injection. Install Sysmon.")
        if not ch.get("Security"):
            notes.append("Security log missing. Not visible: logons, account changes, log clearing.")
        elif (("Security", 4688) not in self.eids) and ((SYSMON, 1) not in self.eids):
            notes.append("No process creation events (4688 or Sysmon 1). Enable 'Audit Process Creation' with "
                         "command line logging.")
        if not ch.get("Microsoft-Windows-PowerShell/Operational"):
            notes.append("PowerShell/Operational log missing. Script content (4104) not visible.")
        if not ch.get("System"):
            notes.append("System log missing. Service installs (7045) not visible.")
        return notes


def scan(paths, sigma_engine=None, progress=None, use_model=True, sigma_report_level="medium") -> ScanResult:
    """Scan EVTX files. The model sees every Sigma hit the engine produces (load it with min_level="low",
    as in training); the report lists only Sigma findings at or above `sigma_report_level`."""
    res = ScanResult()
    builtin = BuiltinEngine()
    files = find_evtx(paths)
    res.files = [str(f) for f in files]
    res.sigma_rules = len(sigma_engine.rules) if sigma_engine else 0
    first = last = ""
    for i, f in enumerate(files):
        if progress:
            progress(i, len(files), f)
        try:
            for ev in iter_file(f):
                res.events += 1
                res.channels[ev["Channel"]] += 1
                res.eids.add((ev["Channel"], ev["EventID"]))
                if ev["Computer"]:
                    res.computers[ev["Computer"]] += 1
                ts = ev["TimeCreated"]
                if ts:
                    first = ts if not first or ts < first else first
                    last = ts if ts > last else last
                fnd = builtin.match(ev)
                if sigma_engine:
                    fnd += sigma_engine.match(ev)
                res.findings.extend(f for f in fnd
                                    if f.source != "sigma" or sev_rank(f.severity) >= sev_rank(sigma_report_level))
                rec = event_record(ev, fnd)
                if rec is not None:
                    res.records.append(rec)
        except Exception as e:  # corrupted file
            res.errors.append(f"{f}: {e}")
    res.findings.extend(builtin.finish())
    res.first, res.last = first, last
    res.findings.sort(key=lambda x: (-sev_rank(x.severity), x.timestamp))
    if use_model:
        try:
            from .ml import assess
            res.model = assess(res.records)
        except FileNotFoundError:
            res.model = None
    return res
