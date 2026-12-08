"""bots_pass.py output -> normalized wcs events (ndjson.gz, one file per host), ready for extract.py.

XmlWinEventLog lines go through readers._xml_event. Classic WinEventLog records (Splunk "LogName=...,
Message=..." text) are mapped back to EventData field names from the rendered message labels. Classic times
are host-local, so each host's offset to UTC is estimated from processes seen in both Security 4688 and
Sysmon 1 (same image and PID); hosts without Sysmon keep offset 0.

Usage: python training/bots_convert.py <pass_dir> <out_dir>
"""
import gzip
import json
import re
import sys
from collections import Counter
from datetime import datetime, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from training.readers import _post, _xml_event  # noqa: E402

PROVIDERS = {"Microsoft Windows security auditing.": "Microsoft-Windows-Security-Auditing",
             "Service Control Manager": "Service Control Manager"}
SUBJECT = {"Subject", "Creator Subject"}
TARGET = {"New Logon", "Target Subject", "Account Whose Credentials Were Used", "Target Account",
          "Account For Which Logon Failed", "New Account", "Account Information", "Target Server", "Group"}
ACCOUNT = {"Security ID": "UserSid", "Account Name": "UserName", "Account Domain": "DomainName",
           "Logon ID": "LogonId", "Group Name": "UserName", "Group Domain": "DomainName"}
LABELS = {"New Process Name": "NewProcessName", "New Process ID": "NewProcessId",
          "Creator Process Name": "ParentProcessName", "Creator Process ID": "ProcessId",
          "Process Command Line": "CommandLine", "Token Elevation Type": "TokenElevationType",
          "Mandatory Label": "MandatoryLabel", "Source Network Address": "IpAddress", "Source Port": "IpPort",
          "Network Address": "IpAddress", "Port": "IpPort", "Logon Process": "LogonProcessName",
          "Authentication Package": "AuthenticationPackageName", "Package Name (NTLM only)": "LmPackageName",
          "Service File Name": "ImagePath", "Service Account": "AccountName", "Service Start Type": "StartType",
          "Application Name": "Application", "Destination Address": "DestAddress",
          "Destination Port": "DestPort", "Source Address": "SourceAddress", "Share Name": "ShareName",
          "Share Path": "ShareLocalPath", "Relative Target Name": "RelativeTargetName",
          "Object Name": "ObjectName", "Object Type": "ObjectType", "Process Name": "ProcessName",
          "Process ID": "ProcessId", "Accesses": "AccessList", "Access Mask": "AccessMask",
          "Status": "Status", "Sub Status": "SubStatus", "Failure Reason": "FailureReason",
          "Ticket Encryption Type": "TicketEncryptionType", "Ticket Options": "TicketOptions",
          "Task Name": "TaskName", "Task Content": "TaskContent", "Elevated Token": "ElevatedToken",
          "Workstation Name": "WorkstationName", "Caller Workstation": "Workstation",
          "Target Server Name": "TargetServerName", "Privileges": "PrivilegeList"}
KV = re.compile(r"^\t*([A-Za-z][A-Za-z0-9 ()/'\-]*?):\t+\s*(.*)$")


def _name(label):
    return LABELS.get(label) or re.sub(r"[^A-Za-z0-9]", "", label)


def classic_event(r: dict) -> dict | None:
    try:
        eid = int(r["EventCode"])
        t = r["_utc"]
    except (KeyError, ValueError):
        return None
    ch = r.get("LogName", "")
    if ch.lower() == "microsoft-windows-powershell/operational":
        ch = "Microsoft-Windows-PowerShell/Operational"
    out = {"Channel": ch, "EventID": eid, "Provider_Name": PROVIDERS.get(r.get("SourceName", ""), r.get("SourceName", "")),
           "Computer": r.get("ComputerName", ""), "TimeCreated": t.strftime("%Y-%m-%dT%H:%M:%S.000000Z"),
           "EventRecordID": r.get("RecordNumber"), "_file": "bots"}
    msg = r.get("Message", "")
    if ch == "Microsoft-Windows-PowerShell/Operational" and eid == 4104:
        m = re.match(r"Creating Scriptblock text \((\d+) of (\d+)\):\n(.*?)\n\nScriptBlock ID: (\S+)", msg, re.S)
        if m:
            out.update(MessageNumber=m.group(1), MessageTotal=m.group(2), ScriptBlockText=m.group(3),
                       ScriptBlockId=m.group(4))
        return out
    section = ""
    for ln in msg.split("\n"):
        if ln and not ln.startswith("\t") and ln.rstrip().endswith(":") and "\t" not in ln:
            section = ln.rstrip()[:-1].strip()
            continue
        m = KV.match(ln)
        if not m:
            continue
        label, val = m.group(1).strip(), m.group(2).strip()
        if label in ACCOUNT and section in SUBJECT:
            key = "Subject" + ACCOUNT[label]
        elif label in ACCOUNT and section in TARGET:
            key = "Target" + ACCOUNT[label]
        elif label in ("Security ID", "Account Name") and section == "Member":
            key = "MemberSid" if label == "Security ID" else "MemberName"
        else:
            key = _name(label)
        if key and val not in ("",):
            out.setdefault(key, val)
    if eid == 4688 and "TargetUserName" in out and out.get("TargetUserName") == "-":
        out.pop("TargetUserName")
    return _post(out)


def _ltime(s):
    try:
        return datetime.strptime(s, "%m/%d/%Y %I:%M:%S %p")
    except ValueError:
        return datetime.strptime(s[:19], "%m/%d/%Y %H:%M:%S")      # some records: 24 h clock plus AM/PM


def _utc(s):
    try:
        return datetime.strptime(s[:19], "%Y-%m-%dT%H:%M:%S") if "T" in s else datetime.strptime(s[:19], "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return None


def fix_times(xml_events, classic):
    """Classic BOTS timestamps are UTC but their AM/PM marker is unreliable (both 12 h and 24 h clocks, wrong
    markers). Walk each log in record-number order and pick, among the readings hour%12 and hour%12+12 on
    the given day and its neighbours, the one closest to the previous record (seeded with the Sysmon median).
    Sets r["_utc"] on every classic record."""
    ts = sorted(t for t in (_utc(e.get("UtcTime") or e.get("TimeCreated", "")) for e in xml_events) if t)
    seed = ts[len(ts) // 2] if ts else None
    by_log = {}
    for r in classic:
        by_log.setdefault(r.get("LogName", ""), []).append(r)
    for recs in by_log.values():
        recs.sort(key=lambda r: int(r.get("RecordNumber") or 0))
        anchor = seed
        for r in recs:
            try:
                base = datetime.strptime(r["_time"][:19], "%m/%d/%Y %H:%M:%S")
            except ValueError:
                try:
                    base = _ltime(r["_time"])
                except ValueError:
                    continue
            base = base.replace(hour=base.hour % 12)
            cands = [base + timedelta(days=d, hours=h) for d in (-1, 0, 1) for h in (0, 12)]
            if anchor is None:
                anchor = _ltime(r["_time"])
            best = min(cands, key=lambda c: abs((c - anchor).total_seconds()))
            r["_utc"] = best
            anchor = best
    # the walk keeps relative order right but can land a whole log 12 h or a day off: shift by the most
    # common difference (in 12 h steps) to Sysmon process creations with the same image and PID
    sysmon = {}
    for e in xml_events:
        if e["EventID"] == 1:
            try:
                sysmon[(e.get("Image", "").lower(), int(str(e.get("ProcessId", "0")), 0))] = _utc(e.get("UtcTime") or "")
            except ValueError:
                pass
    steps = Counter()
    for r in classic:
        if r.get("EventCode") != "4688" or "_utc" not in r:
            continue
        m = re.search(r"New Process ID:\t*(0x[0-9a-fA-F]+)\s*\n\tNew Process Name:\t*(.*)", r.get("Message", ""))
        if m:
            t = sysmon.get((m.group(2).strip().lower(), int(m.group(1), 16)))
            if t:
                steps[round((r["_utc"] - t).total_seconds() / 43200)] += 1
    if steps:
        shift = timedelta(hours=12 * steps.most_common(1)[0][0])
        for r in classic:
            if "_utc" in r:
                r["_utc"] -= shift


def main():
    src, dst = Path(sys.argv[1]), Path(sys.argv[2])
    dst.mkdir(parents=True, exist_ok=True)
    hosts = sorted({p.name.split(".")[0] for p in src.iterdir()})
    for h in hosts:
        xml_events = []
        if (src / f"{h}.xml").exists():
            for line in open(src / f"{h}.xml", encoding="utf-8", errors="replace"):
                e = _xml_event(line.strip(), "bots")
                if e:
                    xml_events.append(e)
        classic = []
        if (src / f"{h}.classic.jsonl").exists():
            classic = [json.loads(l) for l in open(src / f"{h}.classic.jsonl", encoding="utf-8")]
        fix_times(xml_events, classic)
        evs = xml_events + [e for e in (classic_event(r) for r in classic) if e]
        evs.sort(key=lambda e: str(e.get("TimeCreated", "")))
        with gzip.open(dst / f"{h}.ndjson.gz", "wt", encoding="utf-8") as fh:
            for e in evs:
                e["_file"] = "bots"
                fh.write(json.dumps(e, ensure_ascii=False, separators=(",", ":")) + "\n")
        print(h, len(xml_events), len(classic), evs[0]["TimeCreated"] if evs else "", evs[-1]["TimeCreated"] if evs else "", flush=True)


if __name__ == "__main__":
    main()
