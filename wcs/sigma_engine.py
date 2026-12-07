"""Evaluates Sigma rules directly against events in Python.

pySigma loads a rule and parses its condition into a tree (AND/OR/NOT/field=value).
This module evaluates that tree against a normalized event from parser.py.

Supported: modifiers contains/startswith/endswith/all/re/cidr/base64(offset)/windash/
exists/gt/lt/gte/lte/fieldref, keywords, null, numbers.
Not supported (the rule is skipped): correlation rules, placeholders (%...%).
"""
from __future__ import annotations

import ipaddress
import re
import warnings
from pathlib import Path

from sigma.collection import SigmaCollection
from sigma.conditions import (ConditionAND, ConditionFieldEqualsValueExpression, ConditionNOT,
                              ConditionOR, ConditionValueExpression)
from sigma.rule import SigmaRule
from sigma.types import (SigmaBool, SigmaCIDRExpression, SigmaCompareExpression, SigmaExists,
                         SigmaExpansion, SigmaFieldReference, SigmaNull, SigmaNumber, SigmaRegularExpression, SigmaString,
                         SpecialChars)

from .model import Finding

SYSMON = "Microsoft-Windows-Sysmon/Operational"

# logsource.service -> channel
SERVICE_CHANNEL = {
    "security": "Security",
    "system": "System",
    "application": "Application",
    "sysmon": SYSMON,
    "powershell": "Microsoft-Windows-PowerShell/Operational",
    "powershell-classic": "Windows PowerShell",
    "taskscheduler": "Microsoft-Windows-TaskScheduler/Operational",
    "wmi": "Microsoft-Windows-WMI-Activity/Operational",
    "bits-client": "Microsoft-Windows-Bits-Client/Operational",
    "windefend": "Microsoft-Windows-Windows Defender/Operational",
    "ntlm": "Microsoft-Windows-NTLM/Operational",
    "terminalservices-localsessionmanager":
        "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
    "codeintegrity-operational": "Microsoft-Windows-CodeIntegrity/Operational",
    "firewall-as": "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall",
    "dns-client": "Microsoft-Windows-DNS Client Events/Operational",
    "smbclient-security": "Microsoft-Windows-SmbClient/Security",
    "smbclient-connectivity": "Microsoft-Windows-SmbClient/Connectivity",
    "applocker": None,  # several channels; the rule itself checks EventID/Provider
    "msexchange-management": "MSExchange Management",
    "printservice-admin": "Microsoft-Windows-PrintService/Admin",
    "printservice-operational": "Microsoft-Windows-PrintService/Operational",
    "openssh": "OpenSSH/Operational",
    "lsa-server": "Microsoft-Windows-LSA/Operational",
    "appmodel-runtime": "Microsoft-Windows-AppModel-Runtime/Admin",
    "capi2": "Microsoft-Windows-CAPI2/Operational",
    "certificateservicesclient-lifecycle-system":
        "Microsoft-Windows-CertificateServicesClient-Lifecycle-System/Operational",
    "diagnosis-scripted": "Microsoft-Windows-Diagnosis-Scripted/Operational",
    "driver-framework": "Microsoft-Windows-DriverFrameworks-UserMode/Operational",
    "ldap": "Microsoft-Windows-LDAP-Client/Debug",
    "shell-core": "Microsoft-Windows-Shell-Core/Operational",
    "security-mitigations": None,
    "appxdeployment-server": "Microsoft-Windows-AppXDeploymentServer/Operational",
    "appxpackaging-om": "Microsoft-Windows-AppxPackaging/Operational",
    "dns-server": "DNS Server",
    "iis-configuration": "Microsoft-IIS-Configuration/Operational",
    "vhdmp": "Microsoft-Windows-VHDMP/Operational",
    "sysmon-operational": SYSMON,
}

# logsource.category -> [(channel, EventID)]
CATEGORY = {
    "process_creation": [(SYSMON, 1), ("Security", 4688)],
    "network_connection": [(SYSMON, 3)],
    "sysmon_status": [(SYSMON, 4), (SYSMON, 16)],
    "process_termination": [(SYSMON, 5)],
    "driver_load": [(SYSMON, 6)],
    "image_load": [(SYSMON, 7)],
    "create_remote_thread": [(SYSMON, 8)],
    "raw_access_thread": [(SYSMON, 9)],
    "raw_access_read": [(SYSMON, 9)],
    "process_access": [(SYSMON, 10)],
    "file_event": [(SYSMON, 11)],
    "file_creation": [(SYSMON, 11)],
    "registry_add": [(SYSMON, 12)],
    "registry_delete": [(SYSMON, 12)],
    "registry_set": [(SYSMON, 13)],
    "registry_rename": [(SYSMON, 14)],
    "registry_event": [(SYSMON, 12), (SYSMON, 13), (SYSMON, 14)],
    "create_stream_hash": [(SYSMON, 15)],
    "pipe_created": [(SYSMON, 17), (SYSMON, 18)],
    "wmi_event": [(SYSMON, 19), (SYSMON, 20), (SYSMON, 21)],
    "dns_query": [(SYSMON, 22)],
    "file_delete": [(SYSMON, 23), (SYSMON, 26)],
    "file_delete_detected": [(SYSMON, 26)],
    "clipboard_capture": [(SYSMON, 24)],
    "process_tampering": [(SYSMON, 25)],
    "file_block_executable": [(SYSMON, 27)],
    "file_block_shredding": [(SYSMON, 28)],
    "file_executable_detected": [(SYSMON, 29)],
    "sysmon_error": [(SYSMON, 255)],
    "ps_script": [("Microsoft-Windows-PowerShell/Operational", 4104)],
    "ps_module": [("Microsoft-Windows-PowerShell/Operational", 4103)],
    "ps_classic_start": [("Windows PowerShell", 400)],
    "ps_classic_provider_start": [("Windows PowerShell", 600)],
    "ps_classic_script": [("Windows PowerShell", 800)],
}

# Sigma field -> alternative names in the event (e.g. Security 4688 / 4663)
FIELD_ALIASES = {
    "Image": ["NewProcessName", "ProcessName"],
    "ParentImage": ["ParentProcessName"],
    "User": ["SubjectUserName"],
    "TargetFilename": ["ObjectName"],
}

LEVEL_MAP = {"informational": "info", "low": "low", "medium": "medium", "high": "high", "critical": "critical"}


def _sigma_string_regex(s: SigmaString) -> re.Pattern:
    parts = []
    for p in s.s:
        if isinstance(p, str):
            parts.append(re.escape(p))
        elif p == SpecialChars.WILDCARD_MULTI:
            parts.append(".*")
        elif p == SpecialChars.WILDCARD_SINGLE:
            parts.append(".")
        else:
            raise ValueError("placeholder")
    return re.compile("^" + "".join(parts) + "$", re.I | re.S)


class CompiledRule:
    def __init__(self, rule: SigmaRule):
        self.rule = rule
        self.title = rule.title
        self.id = str(rule.id) if rule.id else rule.title
        lvl = rule.level.name.lower() if rule.level else "medium"
        self.severity = LEVEL_MAP.get(lvl, "medium")
        self.techniques = sorted({t.name.upper() for t in rule.tags
                                  if t.namespace == "attack" and re.fullmatch(r"t\d{4}(\.\d{3})?", t.name)})
        self.description = (rule.description or "").strip()
        self.status = rule.status.name.lower() if rule.status else ""
        self.trees = [c.parse() for c in rule.detection.parsed_condition]
        self._cache: dict[int, object] = {}
        self.targets = self._targets(rule.logsource)
        # precompile regexes (raises if the rule uses something unsupported)
        for t in self.trees:
            self._precompile(t)

    @staticmethod
    def _targets(ls):
        """Return (set of channels or None = any, set of EventIDs or None)."""
        if ls.product and ls.product != "windows":
            raise ValueError("not windows")
        if ls.category:
            if ls.category not in CATEGORY:
                raise ValueError(f"category {ls.category}")
            pairs = CATEGORY[ls.category]
            return ({c for c, _ in pairs}, {e for _, e in pairs})
        if ls.service:
            if ls.service not in SERVICE_CHANNEL:
                raise ValueError(f"service {ls.service}")
            ch = SERVICE_CHANNEL[ls.service]
            return ({ch} if ch else None, None)
        return (None, None)

    def _precompile(self, node):
        if isinstance(node, (ConditionAND, ConditionOR, ConditionNOT)):
            for a in node.args:
                self._precompile(a)
        elif isinstance(node, (ConditionFieldEqualsValueExpression, ConditionValueExpression)):
            self._compile_value(node.value)
        else:
            raise ValueError(f"unsupported node {type(node).__name__}")

    def _compile_value(self, v):
        if isinstance(v, SigmaExpansion):
            for x in v.values:
                self._compile_value(x)
            return
        if isinstance(v, SigmaString):
            if v.contains_placeholder():
                raise ValueError("placeholder")
            self._cache[id(v)] = _sigma_string_regex(v)
        elif isinstance(v, SigmaRegularExpression):
            flags = 0
            for f in getattr(v, "flags", set()) or set():
                flags |= {"IGNORECASE": re.I, "MULTILINE": re.M, "DOTALL": re.S}.get(f.name, 0)
            rx = v.regexp
            if isinstance(rx, SigmaString):
                rx = rx.original if rx.original is not None else rx.to_plain()
            self._cache[id(v)] = re.compile(rx, flags)
        elif isinstance(v, SigmaCIDRExpression):
            self._cache[id(v)] = ipaddress.ip_network(str(v.cidr), strict=False)
        elif isinstance(v, (SigmaFieldReference, SigmaNumber, SigmaNull, SigmaBool, SigmaExists, SigmaCompareExpression)):
            pass
        else:
            raise ValueError(f"unsupported value {type(v).__name__}")

    # ---------------------------------------------------------------- matching
    def applies(self, ev) -> bool:
        chans, eids = self.targets
        if chans is not None and ev["Channel"] not in chans:
            return False
        if eids is not None and ev["EventID"] not in eids:
            return False
        return True

    def matches(self, ev) -> bool:
        return any(self._eval(t, ev) for t in self.trees)

    def _eval(self, node, ev) -> bool:
        if isinstance(node, ConditionAND):
            return all(self._eval(a, ev) for a in node.args)
        if isinstance(node, ConditionOR):
            return any(self._eval(a, ev) for a in node.args)
        if isinstance(node, ConditionNOT):
            return not self._eval(node.args[0], ev)
        if isinstance(node, ConditionFieldEqualsValueExpression):
            return self._field(ev, node.field, node.value)
        if isinstance(node, ConditionValueExpression):
            return any(self._value(val, node.value) for k, val in ev.items()
                       if not k.startswith("_") and val is not None)
        return False

    @staticmethod
    def _get(ev, field):
        if field in ev:
            return ev[field]
        for alt in FIELD_ALIASES.get(field, ()):
            if alt in ev:
                return ev[alt]
        return None

    def _field(self, ev, field, value) -> bool:
        val = self._get(ev, field)
        if isinstance(value, SigmaExists):
            return (val is not None) == value.exists
        if isinstance(value, SigmaNull):
            return val is None or val == ""
        if val is None:
            return False
        if isinstance(value, SigmaFieldReference):
            other = self._get(ev, value.field)
            if other is None:
                return False
            a, b = str(val).lower(), str(other).lower()
            if value.starts_with:
                return a.startswith(b)
            if value.ends_with:
                return a.endswith(b)
            return a == b
        return self._value(val, value)

    def _value(self, val, value) -> bool:
        if isinstance(value, SigmaExpansion):
            return any(self._value(val, x) for x in value.values)
        if isinstance(value, SigmaString):
            return bool(self._cache[id(value)].match(str(val)))
        if isinstance(value, SigmaNumber):
            try:
                return int(str(val), 0) == value.number
            except ValueError:
                return str(val) == str(value.number)
        if isinstance(value, SigmaRegularExpression):
            return bool(self._cache[id(value)].search(str(val)))
        if isinstance(value, SigmaCIDRExpression):
            try:
                return ipaddress.ip_address(str(val)) in self._cache[id(value)]
            except ValueError:
                return False
        if isinstance(value, SigmaBool):
            return str(val).lower() == str(value.boolean).lower()
        if isinstance(value, SigmaCompareExpression):
            try:
                n = float(val)
            except (TypeError, ValueError):
                return False
            num = value.number.number
            op = value.op
            name = op.name if hasattr(op, "name") else str(op)
            return {"LT": n < num, "LTE": n <= num, "GT": n > num, "GTE": n >= num}.get(name, False)
        return False


class SigmaEngine:
    def __init__(self, rules_dir: str | Path, min_level: str = "low",
                 include_status=("stable", "test", "experimental")):
        from .model import sev_rank
        self.rules: list[CompiledRule] = []
        self.skipped: dict[str, int] = {}
        files = sorted(Path(rules_dir).rglob("*.yml"))
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            for f in files:
                try:
                    col = SigmaCollection.from_yaml(f.read_text(encoding="utf-8"),
                                                    collect_errors=True)
                except Exception:
                    self._skip("parse error")
                    continue
                for r in col.rules:
                    if not isinstance(r, SigmaRule):
                        self._skip("correlation")
                        continue
                    if r.errors:
                        self._skip("rule error")
                        continue
                    try:
                        cr = CompiledRule(r)
                    except Exception as e:  # unsupported feature
                        self._skip(str(e).split(" ")[0][:30])
                        continue
                    if cr.status and cr.status not in include_status:
                        self._skip(f"status {cr.status}")
                        continue
                    if sev_rank(cr.severity) < sev_rank(min_level):
                        self._skip("level below min")
                        continue
                    cr.path = str(f)
                    self.rules.append(cr)
        # index by channel for speed
        self.by_channel: dict = {}
        self.any_channel: list[CompiledRule] = []
        for r in self.rules:
            chans = r.targets[0]
            if chans is None:
                self.any_channel.append(r)
            else:
                for c in chans:
                    self.by_channel.setdefault(c, []).append(r)

    def _skip(self, why):
        self.skipped[why] = self.skipped.get(why, 0) + 1

    def match(self, ev) -> list[Finding]:
        out = []
        for r in self.by_channel.get(ev["Channel"], []) + self.any_channel:
            if not r.applies(ev):
                continue
            try:
                ok = r.matches(ev)
            except Exception:
                ok = False
            if ok:
                out.append(Finding(
                    f"SIGMA:{r.id}", r.title, r.severity, r.techniques,
                    r.description or "Matched a Sigma rule.", "sigma",
                    ev.get("TimeCreated", ""), ev.get("Computer", ""), ev.get("_file", ""),
                    ev.get("EventRecordID"), _sigma_evidence(ev)))
        return out


_EVIDENCE_KEYS = ("Image", "CommandLine", "ParentImage", "TargetImage", "SourceImage", "GrantedAccess",
                  "TargetObject", "Details", "TargetFilename", "ImageLoaded", "PipeName", "ServiceName",
                  "ImagePath", "TargetUserName", "SubjectUserName", "IpAddress", "LogonType",
                  "ScriptBlockText", "DestinationIp", "DestinationPort", "QueryName", "ShareName",
                  "RelativeTargetName", "TaskName", "User")


def _sigma_evidence(ev):
    d = {}
    for k in _EVIDENCE_KEYS:
        v = ev.get(k)
        if v not in (None, ""):
            v = str(v)
            d[k] = v if len(v) <= 1500 else v[:1500] + " ..."
    if not d:
        d = {"EventID": ev.get("EventID"), "Channel": ev.get("Channel")}
    return d
