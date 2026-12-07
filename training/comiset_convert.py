"""Convert the COMISET selection (raw Elasticsearch NDJSON from comiset_pass.py) to wcs events.

COMISET went through a HELK-style Logstash pipeline that renamed many Windows fields
(process_path, target_process_path, src_ip_addr, ...). iter_comiset() maps them back to the
original EventData names, so the built-in rules and Sigma see the usual fields.

The output is normalized event dicts, one JSON per line, gzip, split by host into files of at most
--max-mb MB: OUT/<host>__NN.ndjson.gz. Two very noisy Sysmon event types are thinned before
writing (see keep()); events dropped there produce no rule hits in practice.

    python training/comiset_convert.py pass_real/selected.ndjson.gz conv_real
"""
from __future__ import annotations

import argparse
import collections
import gzip
import json
import os
import sys
from multiprocessing import Pool

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from training.readers import comiset_event  # noqa: E402

BATCH = 50_000

_NOISY_DIRS = ("c:\\windows\\", "c:\\program files\\", "c:\\program files (x86)\\",
               "c:\\programdata\\microsoft\\windows defender\\")
_REG_KEEP = ("\\currentversion\\run", "\\services\\", "\\image file execution options",
             "\\winlogon", "\\policies\\", "\\lsa", "\\control\\", "\\classes\\clsid",
             "\\scheduledtasks", "\\schedule\\taskcache", "\\appinit", "\\shell", "\\environment",
             "\\securityproviders", "\\wdigest", "\\terminal server", "\\defender", "\\amsi")
_CALLTRACE_SUSP = ("unknown", "dbghelp", "dbgcore", "comsvcs")


def _system_image(p: str) -> bool:
    return str(p or "").lower().startswith(_NOISY_DIRS)


def keep(ev: dict) -> bool:
    """Thin Sysmon 12 (registry key create/delete) and 10 (process access): 90 % of COMISET."""
    if ev["Channel"] != "Microsoft-Windows-Sysmon/Operational":
        return True
    eid = ev["EventID"]
    if eid == 12:
        t = str(ev.get("TargetObject", "")).lower()
        return not _system_image(ev.get("Image")) or any(k in t for k in _REG_KEEP)
    if eid == 10:
        tgt = str(ev.get("TargetImage", "")).lower()
        ct = str(ev.get("CallTrace", "")).lower()
        return (tgt.endswith("\\lsass.exe") or any(k in ct for k in _CALLTRACE_SUSP)
                or not _system_image(ev.get("SourceImage")))
    return True


def work(lines):
    by_host = collections.defaultdict(list)
    n_in = n_out = 0
    for line in lines:
        n_in += 1
        try:
            ev = comiset_event(json.loads(line))
        except ValueError:
            continue
        if ev is None or not keep(ev):
            continue
        n_out += 1
        by_host[ev["Computer"]].append(json.dumps(ev, ensure_ascii=False, separators=(",", ":")))
    return {h: gzip.compress(("\n".join(v) + "\n").encode(), 3) for h, v in by_host.items()}, n_in, n_out


def batches(path):
    buf = []
    with gzip.open(path, "rb") as fh:
        for line in fh:
            if line.strip():
                buf.append(line)
            if len(buf) >= BATCH:
                yield buf
                buf = []
    if buf:
        yield buf


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("src")
    ap.add_argument("out")
    ap.add_argument("--max-mb", type=int, default=300)
    ap.add_argument("--workers", type=int, default=max(1, (os.cpu_count() or 2) - 2))
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    files, sizes, parts = {}, collections.Counter(), collections.Counter()
    tot_in = tot_out = 0

    def write(host, blob):
        safe = "".join(c if c.isalnum() or c in "-_." else "_" for c in host) or "unknown"
        if host not in files or sizes[host] + len(blob) > a.max_mb << 20:
            if host in files:
                files[host].close()
                parts[host] += 1
            files[host] = open(os.path.join(a.out, f"{safe}__{parts[host]:02d}.ndjson.gz"), "wb")
            sizes[host] = 0
        files[host].write(blob)
        sizes[host] += len(blob)

    pending = collections.deque()
    with Pool(a.workers) as pool:
        def collect(res):
            nonlocal tot_in, tot_out
            blobs, n_in, n_out = res
            tot_in += n_in
            tot_out += n_out
            for h, b in blobs.items():
                write(h, b)
            with open(os.path.join(a.out, "progress.txt"), "w") as fh:
                fh.write(f"{tot_in:,} read, {tot_out:,} kept\n")
        for b in batches(a.src):
            pending.append(pool.apply_async(work, (b,)))
            while len(pending) > a.workers * 2:
                collect(pending.popleft().get())
        while pending:
            collect(pending.popleft().get())
    for f in files.values():
        f.close()
    print(f"done: {tot_in:,} read, {tot_out:,} kept, {len(files)} hosts")


if __name__ == "__main__":
    main()
