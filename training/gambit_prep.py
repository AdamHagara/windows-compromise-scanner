"""GAMBiT Experiment 2 (IEEE DataPort, CC BY 4.0), participant E02P01: Elastic Agent JSON -> winlogbeat-style jsonl.gz.

usage: gambit_prep.py LOG_DIR OUT_DIR [CUT_ISO]
LOG_DIR holds the .ds-logs-windows.sysmon_operational / system.security / windows.powershell / system.system json.gz files.
Output: OUT_DIR/pre/<host>/<kind>.jsonl.gz (events before CUT, default 2024-11-09T16:00:00Z = first attacker command
of the Kali log, 11:03 EST) and OUT_DIR/post/<host>/<kind>.jsonl.gz (from CUT on). Sysmon fields are parsed from
the message text (the ECS event_data holds only a few of them); Security 4688 gets NewProcessName, ParentProcessName
and CommandLine from the message.
"""
import glob, gzip, json, os, re, sys
from multiprocessing import Pool
from pathlib import Path

SRC, OUT = Path(sys.argv[1]), Path(sys.argv[2])
CUT = sys.argv[3] if len(sys.argv) > 3 else "2024-11-09T16:00:00"
KV = re.compile(r"^\s*([A-Za-z][A-Za-z0-9 ]*?):\s?(.*)$")
EQ = re.compile(r"^\s*([A-Za-z]\w*)=(.*)$")
SEC_MAP = {"New Process Name": "NewProcessName", "Creator Process Name": "ParentProcessName",
           "Process Command Line": "CommandLine"}
KINDS = {"windows.sysmon_operational": "sysmon", "system.security": "security", "windows.powershell": "powershell",
         "system.system": "system"}


def convert(path):
    kind = next(v for k, v in KINDS.items() if k in path.name)
    files = {}
    n = 0
    for line in gzip.open(path, "rt", encoding="utf-8", errors="replace"):
        try:
            d = json.loads(line)["_source"]
            w = d["winlog"]
        except (ValueError, KeyError, TypeError):
            continue
        ed = dict(w.get("event_data") or {})
        msg = d.get("message") or ""
        if kind == "sysmon":
            for ln in msg.split("\n")[1:]:
                m = KV.match(ln)
                if m:
                    ed.setdefault(m.group(1), m.group(2))
        elif kind == "security" and str(w.get("event_id")) == "4688":
            for ln in msg.split("\n"):
                m = KV.match(ln.replace("\t", " "))
                if m and m.group(1).strip() in SEC_MAP:
                    ed[SEC_MAP[m.group(1).strip()]] = m.group(2).strip()
        elif kind == "powershell":
            for ln in msg.split("\n"):
                m = EQ.match(ln.replace("\t", ""))
                if m:
                    ed.setdefault(m.group(1), m.group(2))
        host = str(w.get("computer_name", "")).split(".")[0].lower()
        ts = d.get("@timestamp", "")
        part = "pre" if ts[:19] < CUT else "post"
        key = (part, host)
        if key not in files:
            p = OUT / part / host / f"{kind}.jsonl.gz"
            p.parent.mkdir(parents=True, exist_ok=True)
            files[key] = (p, gzip.open(str(p) + ".tmp", "wt", compresslevel=3))
        rec = {"@timestamp": ts, "winlog": {"channel": w.get("channel"), "event_id": w.get("event_id"),
               "provider_name": w.get("provider_name"), "computer_name": w.get("computer_name"),
               "record_id": w.get("record_id"), "event_data": ed}}
        files[key][1].write(json.dumps(rec, separators=(",", ":")) + "\n")
        n += 1
    for p, fh in files.values():
        fh.close()
        os.replace(str(p) + ".tmp", p)
    return path.name, n


if __name__ == "__main__":
    ins = [p for p in sorted(SRC.glob("*.json.gz")) if any(k in p.name for k in KINDS)]
    with Pool(4) as pool:
        for name, n in pool.imap_unordered(convert, ins):
            print(name, n, flush=True)
