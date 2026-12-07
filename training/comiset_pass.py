"""One streaming pass over a COMISET export (NDJSON, Elasticsearch records) read from stdin.

The archives unpack to 160 GB (lab) and 935 GB (real), so they are never extracted:

    unzip -p Comiset23_Real_Environment_Dataset.zip | python training/comiset_pass.py OUT --days 04-07,18-21

The pass keeps raw lines of the channels the rules use, for the selected days (all days if --days is
not given), gzip-compressed in OUT/selected.ndjson.gz. It also writes OUT/stats.json (counts per
channel+event ID, per host+day, label fields) and OUT/samples.ndjson (a few raw records per
channel+event ID, to build the field mapping). Work is spread over all cores; only regexes run on
every line, full JSON parsing happens later on the much smaller selection.
"""
from __future__ import annotations

import argparse
import collections
import gzip
import json
import os
import re
import sys
import time
from multiprocessing import Pool

CHANNELS = {
    "Security", "System", "Application", "Windows PowerShell",
    "Microsoft-Windows-PowerShell/Operational", "Microsoft-Windows-Sysmon/Operational",
    "Microsoft-Windows-TaskScheduler/Operational", "Microsoft-Windows-Windows Defender/Operational",
    "Microsoft-Windows-WMI-Activity/Operational", "Microsoft-Windows-Bits-Client/Operational",
    "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
    "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational",
    "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall",
    "Microsoft-Windows-WinRM/Operational", "Microsoft-Windows-SmbClient/Security",
    "Microsoft-Windows-NTLM/Operational", "Microsoft-Windows-LSA/Operational",
    "Microsoft-Windows-DNS Client Events/Operational", "Microsoft-Windows-CodeIntegrity/Operational",
    "Microsoft-Windows-PrintService/Operational", "Microsoft-Windows-PrintService/Admin",
    "Microsoft-Windows-AppXDeploymentServer/Operational", "Microsoft-Windows-Shell-Core/Operational",
}
CHUNK = 64 << 20
SAMPLES_PER_KEY = 3

R_LOG = re.compile(rb'"log_name":"([^"]*)"')
R_EID = re.compile(rb'"event_id":"?(\d+)')
R_HOST = re.compile(rb'"host_name":"([^"]*)"')
R_DAY = re.compile(rb'"event_original_time":"(\d{4}-\d\d-(\d\d))T(\d\d)')
R_TECH = re.compile(rb'"Rule_technique_id":"([^"]*)"')

DAYS: set[str] | None = None


def _init(days):
    global DAYS
    DAYS = days


def work(chunk: bytes):
    by_key = collections.Counter()
    by_host_day = collections.Counter()
    kept_host_day = collections.Counter()
    tech = collections.Counter()
    samples = {}
    keep = []
    for line in chunk.split(b"\n"):
        if not line:
            continue
        m = R_LOG.search(line)
        log = m.group(1).decode("utf-8", "replace") if m else "?"
        m = R_EID.search(line)
        eid = m.group(1).decode() if m else "?"
        m = R_HOST.search(line)
        host = m.group(1).decode("utf-8", "replace").lower() if m else "?"
        m = R_DAY.search(line)
        day, dom = (m.group(1).decode(), m.group(2).decode()) if m else ("?", "?")
        key = f"{log}|{eid}"
        by_key[key] += 1
        by_host_day[f"{host}|{day}"] += 1
        m = R_TECH.search(line)
        if m:
            tech[f"{host}|{day}|{m.group(1).decode('utf-8', 'replace')}"] += 1
        if log not in CHANNELS:
            continue
        if key not in samples:
            samples[key] = []
        if len(samples[key]) < SAMPLES_PER_KEY:
            samples[key].append(line.decode("utf-8", "replace"))
        if DAYS is not None and dom not in DAYS:
            continue
        kept_host_day[f"{host}|{day}"] += 1
        keep.append(line)
    blob = gzip.compress(b"\n".join(keep) + b"\n", 1) if keep else b""
    return by_key, by_host_day, kept_host_day, tech, samples, blob, len(chunk)


def chunks(stream):
    rest = b""
    while True:
        buf = stream.read(CHUNK)
        if not buf:
            if rest:
                yield rest
            return
        buf = rest + buf
        cut = buf.rfind(b"\n")
        if cut < 0:
            rest = buf
            continue
        rest = buf[cut + 1:]
        yield buf[:cut]


def parse_days(spec):
    if not spec:
        return None
    out = set()
    for part in spec.split(","):
        a, _, b = part.partition("-")
        for d in range(int(a), int(b or a) + 1):
            out.add(f"{d:02d}")
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("out")
    ap.add_argument("--days", help="days of month to keep, e.g. 04-07,18-21 (default: all)")
    ap.add_argument("--workers", type=int, default=max(1, (os.cpu_count() or 2) - 2))
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    days = parse_days(a.days)

    by_key, by_host_day, kept, tech = (collections.Counter() for _ in range(4))
    samples: dict[str, list] = {}
    done = 0
    t0 = time.time()
    out = open(os.path.join(a.out, "selected.ndjson.gz"), "wb")
    pending = collections.deque()
    stdin = sys.stdin.buffer

    def collect(res):
        nonlocal done
        k, hd, kd, te, sm, blob, n = res
        by_key.update(k)
        by_host_day.update(hd)
        kept.update(kd)
        tech.update(te)
        for key, lines in sm.items():
            cur = samples.setdefault(key, [])
            cur.extend(lines[:SAMPLES_PER_KEY - len(cur)])
        if blob:
            out.write(blob)
        done += n
        with open(os.path.join(a.out, "progress.txt"), "w") as fh:
            gb = done / 1e9
            fh.write(f"{gb:.1f} GB read, {gb / max(time.time() - t0, 1) * 1000:.0f} MB/s, "
                     f"{sum(kept.values()):,} lines kept, {time.time() - t0:.0f} s\n")

    with Pool(a.workers, initializer=_init, initargs=(days,)) as pool:
        for c in chunks(stdin):
            pending.append(pool.apply_async(work, (c,)))
            while len(pending) > a.workers * 2:
                collect(pending.popleft().get())
        while pending:
            collect(pending.popleft().get())
    out.close()

    with open(os.path.join(a.out, "stats.json"), "w") as fh:
        json.dump({"bytes": done, "seconds": round(time.time() - t0),
                   "by_channel_event": dict(by_key.most_common()),
                   "by_host_day": dict(sorted(by_host_day.items())),
                   "kept_by_host_day": dict(sorted(kept.items())),
                   "technique_by_host_day": dict(sorted(tech.items()))}, fh, indent=0)
    with open(os.path.join(a.out, "samples.ndjson"), "w") as fh:
        for key in sorted(samples):
            for line in samples[key]:
                fh.write(line + "\n")
    print(f"done: {done / 1e9:.1f} GB in {time.time() - t0:.0f} s, kept {sum(kept.values()):,} lines")


if __name__ == "__main__":
    main()
