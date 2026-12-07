"""Readers for the non-EVTX formats used in training (OTRF JSON lines, Splunk attack_data XML).

Both produce the same normalized event dict as wcs.parser.normalize().
"""
from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET

from wcs.parser import _4688_ALIASES

NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
_DROP = {"Message", "@version", "port", "host", "tags", "EventReceivedTime", "SourceModuleName",
         "SourceModuleType", "Keywords", "Severity", "SeverityValue", "EventType", "OpcodeValue", "Opcode"}


def _post(out: dict) -> dict:
    if out["Channel"] == "Security" and out["EventID"] == 4688:
        for src, dst in _4688_ALIASES.items():
            if src in out and dst not in out:
                out[dst] = out[src]
        if "Image" in out:
            out.setdefault("OriginalFileName", str(out["Image"]).rsplit("\\", 1)[-1])
    return out


def iter_otrf(path):
    """OTRF / Mordor: NXLog JSON, one event per line, EventData fields at top level."""
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                d = json.loads(line)
            except ValueError:
                continue
            try:
                eid = int(d.get("EventID"))
            except (TypeError, ValueError):
                continue
            out = {"Channel": d.get("Channel") or "", "EventID": eid,
                   "Provider_Name": d.get("SourceName", ""), "Computer": d.get("Hostname", ""),
                   "TimeCreated": d.get("@timestamp", ""), "EventRecordID": d.get("RecordNumber"),
                   "_file": str(path)}
            for k, v in d.items():
                if k in _DROP or k in out or k.startswith("@"):
                    continue
                if isinstance(v, (dict, list)):
                    continue
                out[k] = v
            yield _post(out)


_EV_RE = re.compile(r"<Event[ >].*?</Event>", re.S)


def _xml_event(s: str, path) -> dict | None:
    try:
        root = ET.fromstring(s)
    except ET.ParseError:
        return None
    sys_ = root.find(f"{NS}System")
    if sys_ is None:
        return None
    def t(tag):
        e = sys_.find(f"{NS}{tag}")
        return e
    try:
        eid = int(t("EventID").text)
    except (AttributeError, TypeError, ValueError):
        return None
    prov = t("Provider")
    tc = t("TimeCreated")
    sec = t("Security")
    out = {"Channel": (t("Channel").text if t("Channel") is not None else "") or "", "EventID": eid,
           "Provider_Name": prov.get("Name", "") if prov is not None else "",
           "Computer": (t("Computer").text if t("Computer") is not None else "") or "",
           "TimeCreated": tc.get("SystemTime", "") if tc is not None else "",
           "EventRecordID": t("EventRecordID").text if t("EventRecordID") is not None else None,
           "_file": str(path)}
    if sec is not None and sec.get("UserID"):
        out["SecurityUserID"] = sec.get("UserID")
    ed = root.find(f"{NS}EventData")
    if ed is not None:
        unnamed = []
        for d in ed:
            name = d.get("Name")
            if name:
                out.setdefault(name, d.text or "")
            elif d.text:
                unnamed.append(d.text)
        if unnamed:
            out.setdefault("Data", "\n".join(unnamed))
    ud = root.find(f"{NS}UserData")
    if ud is not None:
        for e in ud.iter():
            tag = e.tag.split("}")[-1]
            if e.text and e.text.strip() and len(e) == 0:
                out.setdefault(tag, e.text)
    return _post(out)


def iter_splunk_xml(path):
    """Splunk attack_data XmlWinEventLog: <Event> elements, usually one per line."""
    with open(path, encoding="utf-8", errors="replace") as fh:
        buf = ""
        for line in fh:
            buf += line
            if "</Event>" not in buf:
                if len(buf) > 5_000_000:
                    buf = ""
                continue
            for m in _EV_RE.finditer(buf):
                ev = _xml_event(m.group(0), path)
                if ev:
                    yield ev
            buf = buf[buf.rfind("</Event>") + 8:]
