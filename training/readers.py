"""Readers for the non-EVTX formats used in training (OTRF JSON lines, Splunk attack_data XML).

Both produce the same normalized event dict as wcs.parser.normalize().
"""
from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET

try:
    from wcs.parser import _4688_ALIASES
except ImportError:  # converter on a machine without the evtx package
    _4688_ALIASES = {"NewProcessName": "Image", "ParentProcessName": "ParentImage", "SubjectUserName": "User"}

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


def _from_winlogbeat(d: dict) -> dict:
    """Winlogbeat 6 event (log_name, event_id, computer_name, event_data{...}) or Winlogbeat 7 event
    (winlog{channel, event_id, computer_name, event_data{...}}) -> NXLog-style flat dict."""
    if isinstance(d.get("winlog"), dict):
        w = d["winlog"]
        d = {"event_id": w.get("event_id"), "log_name": w.get("channel", ""),
             "source_name": w.get("provider_name", ""), "computer_name": w.get("computer_name", ""),
             "@timestamp": d.get("@timestamp", ""), "record_number": w.get("record_id"),
             "event_data": w.get("event_data"), "user_data": w.get("user_data")}
    out = {"EventID": d.get("event_id"), "Channel": d.get("log_name", ""), "SourceName": d.get("source_name", ""),
           "Hostname": d.get("computer_name", ""), "@timestamp": d.get("@timestamp", ""),
           "RecordNumber": d.get("record_number")}
    ed = d.get("event_data")
    if isinstance(ed, dict):
        for k, v in ed.items():
            out.setdefault(k, v)
    ud = d.get("user_data")
    if isinstance(ud, dict):
        for k, v in ud.items():
            if not isinstance(v, (dict, list)):
                out.setdefault(k, v)
    return out


def iter_otrf(path):
    """OTRF / Mordor: NXLog JSON, one event per line, EventData fields at top level."""
    import gzip
    opener = gzip.open if str(path).endswith(".gz") else open
    with opener(path, "rt", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                d = json.loads(line)
            except ValueError:
                continue
            if "EventID" not in d and ("event_data" in d or "winlog" in d):  # Winlogbeat (OTRF APT3)
                d = _from_winlogbeat(d)
            try:
                eid = int(d.get("EventID"))
            except (TypeError, ValueError):
                continue
            ch = d.get("Channel") or ""
            if ch.lower() == "security":
                ch = "Security"
            out = {"Channel": ch, "EventID": eid,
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


# COMISET (winlogbeat -> HELK-style Logstash): renamed fields back to the EventData names.
SYSMON = "Microsoft-Windows-Sysmon/Operational"
_CM_META = {"_index", "etl_host_agent_ephemeral_uid", "etl_host_agent_uid", "etl_version", "etl_processed_time",
            "etl_pipeline", "etl_host_agent_type", "beat_name", "beat_version", "beat_hostname", "type", "version",
            "@version", "@timestamp", "level", "task", "opcode", "provider_guid", "log_name", "event_id",
            "source_name", "record_number", "host_name", "event_original_time", "event_original_message",
            "thread_id", "z_elastic_ecs", "event_recorded_time", "event_timezone", "keywords", "activity_id",
            "process_id", "z_logstash_pipeline", "meta_dst_ip_geo", "meta_src_ip_geo", "action"}
_CM_SYSMON = {"process_path": "Image", "process_guid": "ProcessGuid", "process_id": "ProcessId",
              "user_account": "User", "process_parent_path": "ParentImage",
              "process_parent_id": "ParentProcessId", "process_parent_guid": "ParentProcessGuid",
              "src_ip_addr": "SourceIp", "dst_ip_addr": "DestinationIp", "src_port": "SourcePort",
              "dst_port": "DestinationPort", "dst_host_name": "DestinationHostname",
              "src_host_name": "SourceHostname", "network_initiated": "Initiated",
              "network_protocol": "Protocol", "dst_port_name": "DestinationPortName",
              "file_creation_time": "CreationUtcTime",
              "file_previous_creation_time": "PreviousCreationUtcTime",
              "target_process_path": "TargetImage", "target_process_id": "TargetProcessId",
              "target_process_guid": "TargetProcessGuid"}
_CM_SYSMON_SRC = {"process_path": "SourceImage", "process_id": "SourceProcessId",
                  "process_guid": "SourceProcessGuid"}          # events 8 and 10
_CM_SECURITY = {"logon_type": "LogonType", "src_ip_addr": "IpAddress", "src_port": "IpPort",
                "process_path": "ProcessName", "process_id_orig": "ProcessId",
                "object_name": "ObjectName", "object_type": "ObjectType", "object_server": "ObjectServer",
                "object_handle_id": "HandleId", "group_name": "TargetUserName", "group_sid": "TargetSid",
                "group_domain": "TargetDomainName", "target_user_name": "MemberName",
                "target_user_sid": "MemberSid", "user_name": "SubjectUserName", "user_sid": "SubjectUserSid",
                "user_domain": "SubjectDomainName", "user_logon_id": "SubjectLogonId",
                "target_process_path": "TargetProcessName", "target_process_id_orig": "TargetProcessId"}
_CM_4688 = {"process_path": "NewProcessName", "process_id_orig": "NewProcessId",
            "process_parent_path": "ParentProcessName"}
_CM_SKIP_SYSMON = {"process_name", "process_parent_name", "target_process_name", "user_name", "user_domain",
                   "rule_technique_id", "rule_technique_name"}


def comiset_event(d: dict) -> dict | None:
    """One COMISET Elasticsearch record -> normalized wcs event (same shape as parser.normalize())."""
    s = d.get("_source", d)
    try:
        eid = int(s.get("event_id"))
    except (TypeError, ValueError):
        return None
    ch = s.get("log_name") or ""
    out = {"Channel": ch, "EventID": eid, "Provider_Name": s.get("source_name", ""),
           "Computer": str(s.get("host_name", "")).lower(),
           "TimeCreated": s.get("event_original_time") or s.get("@timestamp", ""),
           "EventRecordID": s.get("record_number"), "_file": "comiset"}
    if ch == SYSMON:
        ren = dict(_CM_SYSMON)
        if eid in (8, 10):
            ren.update(_CM_SYSMON_SRC)
        skip = _CM_SKIP_SYSMON
    elif ch == "Security":
        ren = dict(_CM_SECURITY)
        if eid == 4688:
            ren.update(_CM_4688)
        skip = {"process_name", "process_parent_name", "target_process_name"}
    else:
        ren, skip = {}, set()
    params = []
    hashes = []
    for k, v in s.items():
        if k in _CM_META and k not in ren:
            continue
        if k in skip or isinstance(v, (dict, list)):
            continue
        if k.startswith("hash_"):
            hashes.append(f"{k[5:].upper()}={v}")
            continue
        if k.startswith("param") and k[5:].isdigit():
            params.append((int(k[5:]), str(v)))
        if k in ren:
            k = ren[k]
        elif k[:1].islower() and ch in (SYSMON, "Security") and ("_" in k):
            continue          # pipeline enrichment (src_ip_rfc, meta_*, ...)
        out.setdefault(k, v)
    if hashes:
        out.setdefault("Hashes", ",".join(sorted(hashes)))
    if params:
        out.setdefault("Data", "\n".join(v for _, v in sorted(params)))
    return _post(out)


_VOLATILE = {"TimeCreated", "EventRecordID", "ProcessId", "ProcessGuid", "SourceProcessGuid", "SourceProcessId",
             "TargetProcessGuid", "TargetProcessId", "ParentProcessId", "ParentProcessGuid", "LogonGuid",
             "SourceThreadId", "NewThreadId", "SourcePort", "UtcTime", "CreationUtcTime", "_file", "ThreadID",
             "PreviousCreationUtcTime", "QueryResults", "ActivityID"}


def iter_ndjson_gz(path, dedupe=True):
    """Events already normalized (e.g. by comiset_convert.py), one JSON per line, gzip.

    dedupe: drop repeats of an event that differs from an earlier one on the same day only in time, record
    number, PIDs/GUIDs or ports (COMISET has millions of identical registry writes from one program). Rules
    look at one event at a time, so repeats add no new hits; only per-flag counts get smaller."""
    import gzip
    seen = set()
    with gzip.open(path, "rt", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            try:
                ev = json.loads(line)
            except ValueError:
                continue
            if dedupe:
                key = hash((str(ev.get("TimeCreated", ""))[:10],
                            tuple(sorted((k, str(v)) for k, v in ev.items() if k not in _VOLATILE))))
                if key in seen:
                    continue
                seen.add(key)
            yield ev
