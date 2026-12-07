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


def _sigma_string_parts(s: SigmaString) -> list:
    for p in s.s:
        if not isinstance(p, str) and p not in (SpecialChars.WILDCARD_MULTI, SpecialChars.WILDCARD_SINGLE):
            raise ValueError("placeholder")
    return s.s


def _sigma_string_regex(s: SigmaString) -> re.Pattern:
    parts = []
    for p in _sigma_string_parts(s):
        if isinstance(p, str):
            parts.append(re.escape(p))
        elif p == SpecialChars.WILDCARD_MULTI:
            parts.append(".*")
        else:
            parts.append(".")
    return re.compile("^" + "".join(parts) + "$", re.I | re.S)


def _lazy(make):
    """Function that builds its value on the first call (regex compilation is most of the load time)."""
    box = []

    def get():
        if not box:
            box.append(make())
        return box[0]
    return get


def _simple(v):
    """(kind, lowercase literal) if v is a SigmaString literal with at most a leading and a trailing '*'."""
    if not isinstance(v, SigmaString):
        return None
    parts = list(v.s)
    lead = bool(parts) and parts[0] == SpecialChars.WILDCARD_MULTI
    trail = len(parts) > int(lead) and parts[-1] == SpecialChars.WILDCARD_MULTI
    mid = parts[int(lead):len(parts) - int(trail)]
    if not all(isinstance(p, str) for p in mid):
        return None
    lit = "".join(mid).lower()
    if not lit:
        return None
    return ("contains" if lead and trail else "startswith" if trail else "endswith" if lead else "eq"), lit


def _literals_matcher(items):
    """Matcher (val, s, low) -> bool for a list of (kind, literal); same result as the regexes of
    _sigma_string_regex ('$' also matches before a final newline)."""
    eqs = frozenset(x for k, lit in items if k == "eq" for x in (lit, lit + "\n"))
    sw = tuple(lit for k, lit in items if k == "startswith")
    ew = tuple(x for k, lit in items if k == "endswith" for x in (lit, lit + "\n"))
    cs = tuple(lit for k, lit in items if k == "contains")
    if len(cs) > 3:
        rx = _lazy(lambda: re.compile("|".join(re.escape(c) for c in cs), re.S))
        has = lambda low: rx().search(low) is not None  # noqa: E731
    else:
        def has(low):
            for c in cs:
                if c in low:
                    return True
            return False
    if not sw and not ew and not cs:
        return lambda val, s, low: low in eqs
    if not eqs and not sw and not ew:
        return lambda val, s, low: has(low)

    def m(val, s, low):
        if low in eqs:
            return True
        if sw and low.startswith(sw):
            return True
        if ew and low.endswith(ew):
            return True
        return bool(cs) and has(low)
    return m


def _string_matcher(v: SigmaString):
    """Matcher (val, s, low) -> bool with the semantics of _sigma_string_regex."""
    simple = _simple(v)
    if simple:
        return _literals_matcher([simple])
    rx = _lazy(lambda: _sigma_string_regex(v))
    return lambda val, s, low: rx().match(s) is not None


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
        self.author = (rule.author or "").strip()
        self.trees = [c.parse() for c in rule.detection.parsed_condition]
        self.targets = self._targets(rule.logsource)
        # check that the rule uses only supported features (raises otherwise)
        for t in self.trees:
            self._check(t)
        self._build()

    # Compiled matchers are closures and cannot be pickled; they are rebuilt after loading.
    def __getstate__(self):
        d = self.__dict__.copy()
        d.pop("_fns", None)
        return d

    def __setstate__(self, d):
        self.__dict__.update(d)
        self._build()

    def _build(self):
        self._fns = [self._node(t) for t in self.trees]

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

    def _check(self, node):
        if isinstance(node, (ConditionAND, ConditionOR, ConditionNOT)):
            for a in node.args:
                self._check(a)
        elif isinstance(node, (ConditionFieldEqualsValueExpression, ConditionValueExpression)):
            self._check_value(node.value)
        else:
            raise ValueError(f"unsupported node {type(node).__name__}")

    def _check_value(self, v):
        if isinstance(v, SigmaExpansion):
            for x in v.values:
                self._check_value(x)
            return
        if isinstance(v, SigmaString):
            if v.contains_placeholder():
                raise ValueError("placeholder")
            _sigma_string_parts(v)
        elif isinstance(v, SigmaRegularExpression):
            self._regex(v)
        elif isinstance(v, SigmaCIDRExpression):
            ipaddress.ip_network(str(v.cidr), strict=False)
        elif isinstance(v, (SigmaFieldReference, SigmaNumber, SigmaNull, SigmaBool, SigmaExists, SigmaCompareExpression)):
            pass
        else:
            raise ValueError(f"unsupported value {type(v).__name__}")

    @staticmethod
    def _regex(v: SigmaRegularExpression) -> re.Pattern:
        flags = 0
        for f in getattr(v, "flags", set()) or set():
            flags |= {"IGNORECASE": re.I, "MULTILINE": re.M, "DOTALL": re.S}.get(f.name, 0)
        rx = v.regexp
        if isinstance(rx, SigmaString):
            rx = rx.original if rx.original is not None else rx.to_plain()
        return re.compile(rx, flags)

    # ---------------------------------------------------------------- compilation to closures
    # Every node becomes fn(ev, lc) -> bool. lc caches (str(value), str(value).lower()) per field for one event.
    def _node(self, node):
        if isinstance(node, (ConditionAND, ConditionOR)):
            args = node.args
            fns = []
            if isinstance(node, ConditionOR):
                # field: [a, b, c] lists -> one matcher with set / tuple lookups
                groups: dict = {}
                rest = []
                for a in args:
                    if isinstance(a, ConditionFieldEqualsValueExpression) and _simple(a.value):
                        groups.setdefault(a.field, []).append(_simple(a.value))
                    else:
                        rest.append(a)
                fns = [self._field_fn(fld, None, _literals_matcher(items)) for fld, items in groups.items()]
                args = rest
            fns += [self._node(a) for a in args]
            if len(fns) == 1:
                return fns[0]
            if isinstance(node, ConditionAND):
                def f_and(ev, lc):
                    for g in fns:
                        if not g(ev, lc):
                            return False
                    return True
                return f_and

            def f_or(ev, lc):
                for g in fns:
                    if g(ev, lc):
                        return True
                return False
            return f_or
        if isinstance(node, ConditionNOT):
            g = self._node(node.args[0])
            return lambda ev, lc: not g(ev, lc)
        if isinstance(node, ConditionFieldEqualsValueExpression):
            return self._field_fn(node.field, node.value)
        if isinstance(node, ConditionValueExpression):
            vm = self._value_fn(node.value)

            def f_kw(ev, lc):
                vals = lc.get("\0")
                if vals is None:
                    vals = lc["\0"] = [(val, str(val), str(val).lower()) for k, val in ev.items()
                                        if not k.startswith("_") and val is not None]
                for val, s, low in vals:
                    if vm(val, s, low):
                        return True
                return False
            return f_kw
        return lambda ev, lc: False

    @staticmethod
    def _getter(field):
        alts = (field,) + tuple(FIELD_ALIASES.get(field, ()))
        if len(alts) == 1:
            return lambda ev: ev.get(field)

        def get(ev):
            for a in alts:
                if a in ev:
                    return ev[a]
            return None
        return get

    def _field_fn(self, field, value, vm=None):
        get = self._getter(field)
        if vm is not None:
            value = None
        if isinstance(value, SigmaExists):
            want = value.exists
            return lambda ev, lc: (get(ev) is not None) == want
        if isinstance(value, SigmaNull):
            def f_null(ev, lc):
                val = get(ev)
                return val is None or val == ""
            return f_null
        if isinstance(value, SigmaFieldReference):
            other = self._getter(value.field)
            sw, ew = value.starts_with, value.ends_with

            def f_ref(ev, lc):
                val = get(ev)
                if val is None:
                    return False
                o = other(ev)
                if o is None:
                    return False
                a, b = str(val).lower(), str(o).lower()
                if sw:
                    return a.startswith(b)
                if ew:
                    return a.endswith(b)
                return a == b
            return f_ref
        vm = vm or self._value_fn(value)

        def f_field(ev, lc):
            val = get(ev)
            if val is None:
                return False
            t = lc.get(field)
            if t is None:
                s = str(val)
                t = lc[field] = (s, s.lower())
            return vm(val, t[0], t[1])
        return f_field

    def _value_fn(self, value):
        """Matcher (val, s, low) -> bool, where s = str(val) and low = s.lower()."""
        if isinstance(value, SigmaExpansion):
            if all(_simple(x) for x in value.values):
                return _literals_matcher([_simple(x) for x in value.values])
            ms = [self._value_fn(x) for x in value.values]

            def m_any(val, s, low):
                for m in ms:
                    if m(val, s, low):
                        return True
                return False
            return m_any
        if isinstance(value, SigmaString):
            return _string_matcher(value)
        if isinstance(value, SigmaNumber):
            n = value.number
            ns = str(n)

            def m_num(val, s, low):
                try:
                    return int(s, 0) == n
                except ValueError:
                    return s == ns
            return m_num
        if isinstance(value, SigmaRegularExpression):
            rx = _lazy(lambda: self._regex(value))
            return lambda val, s, low: rx().search(s) is not None
        if isinstance(value, SigmaCIDRExpression):
            net = _lazy(lambda: ipaddress.ip_network(str(value.cidr), strict=False))

            def m_cidr(val, s, low):
                try:
                    return ipaddress.ip_address(s) in net()
                except ValueError:
                    return False
            return m_cidr
        if isinstance(value, SigmaBool):
            b = str(value.boolean).lower()
            return lambda val, s, low: low == b
        if isinstance(value, SigmaCompareExpression):
            num = value.number.number
            name = value.op.name if hasattr(value.op, "name") else str(value.op)

            def m_cmp(val, s, low):
                try:
                    x = float(val)
                except (TypeError, ValueError):
                    return False
                return {"LT": x < num, "LTE": x <= num, "GT": x > num, "GTE": x >= num}.get(name, False)
            return m_cmp
        return lambda val, s, low: False

    # ---------------------------------------------------------------- matching
    def applies(self, ev) -> bool:
        chans, eids = self.targets
        if chans is not None and ev["Channel"] not in chans:
            return False
        if eids is not None and ev["EventID"] not in eids:
            return False
        return True

    def matches(self, ev, lc=None) -> bool:
        lc = {} if lc is None else lc
        for f in self._fns:
            if f(ev, lc):
                return True
        return False


class SigmaEngine:
    """Loads Sigma rules from a folder of .yml files, or from a cache written by save() (much faster)."""

    def __init__(self, rules_dir: str | Path, min_level: str = "low",
                 include_status=("stable", "test", "experimental")):
        from .model import sev_rank
        self.rules: list[CompiledRule] = []
        self.skipped: dict[str, int] = {}
        if Path(rules_dir).is_file():
            self.__dict__.update(self._read_cache(rules_dir, min_level))
            self._index()
            return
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
        self.min_level = min_level
        self._index()

    def _index(self):
        self.by_channel: dict = {}
        self.any_channel: list[CompiledRule] = []
        for r in self.rules:
            chans = r.targets[0]
            if chans is None:
                self.any_channel.append(r)
            else:
                for c in chans:
                    self.by_channel.setdefault(c, []).append(r)
        self._by_key: dict = {}   # (Channel, EventID) -> rules that apply, filled on demand

    # ---------------------------------------------------------------- cache
    CACHE_FORMAT = "wcs-sigma-1"

    def save(self, path: str | Path) -> None:
        """Write the parsed rules to a pickle file (loads in about a second instead of ~10 s)."""
        import pickle
        state = {"format": self.CACHE_FORMAT, "min_level": self.min_level, "rules": self.rules,
                 "skipped": self.skipped}
        data = pickle.dumps(state, protocol=pickle.HIGHEST_PROTOCOL)
        if str(path).endswith(".xz"):   # ~8x smaller, decompresses in a fraction of a second
            import lzma
            data = lzma.compress(data, preset=9 | lzma.PRESET_EXTREME)
        Path(path).write_bytes(data)

    def _read_cache(self, path, min_level):
        import pickle  # only load cache files this program wrote (pickle runs code)
        data = Path(path).read_bytes()
        if data[:6] == b"\xfd7zXZ\x00":
            import lzma
            data = lzma.decompress(data)
        state = pickle.loads(data)
        if state.get("format") != self.CACHE_FORMAT:
            raise ValueError(f"{path}: not a Sigma rule cache")
        from .model import sev_rank
        if sev_rank(state["min_level"]) > sev_rank(min_level):
            raise ValueError(f"{path}: cache holds only rules of level {state['min_level']} and above")
        rules = [r for r in state["rules"] if sev_rank(r.severity) >= sev_rank(min_level)]
        return {"rules": rules, "skipped": state["skipped"], "min_level": min_level}

    def _skip(self, why):
        self.skipped[why] = self.skipped.get(why, 0) + 1

    def rules_for(self, channel, eid) -> list[CompiledRule]:
        key = (channel, eid)
        rules = self._by_key.get(key)
        if rules is None:
            probe = {"Channel": channel, "EventID": eid}
            rules = [r for r in self.by_channel.get(channel, []) + self.any_channel if r.applies(probe)]
            self._by_key[key] = rules
        return rules

    def match(self, ev) -> list[Finding]:
        out = []
        lc: dict = {}
        for r in self.rules_for(ev["Channel"], ev["EventID"]):
            try:
                ok = r.matches(ev, lc)
            except Exception:
                ok = False
            if ok:
                out.append(Finding(
                    f"SIGMA:{r.id}", r.title, r.severity, r.techniques,
                    r.description or "Matched a Sigma rule.", "sigma",
                    ev.get("TimeCreated", ""), ev.get("Computer", ""), ev.get("_file", ""),
                    ev.get("EventRecordID"), _sigma_evidence(ev), r.author))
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
