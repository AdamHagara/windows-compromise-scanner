"""Stage 1b: audit-coverage summary and process-creation events of every extraction job.

    WCS_DATA=... python training/proc_extract.py OUTDIR

Same job list as extract.py. Output per job: OUT/<source>/<recording>__<shard>.pkl with
  {"counts": {(channel, event_id): n}, "t0", "t1" (ISO strings), "procs": [(t, image, parent, cmd, user, logon_id, integrity, src)],
   "logons": [(t, logon_id, type, user, ip)], "n_events", ...}
Used by coverage.py (insufficient-audit-data check) and chains.py (process-chain scoring).
"""
from __future__ import annotations

import os
import pickle
import sys
import time
from collections import Counter
from multiprocessing import Pool
from pathlib import Path

sys.argv = [sys.argv[0], *sys.argv[1:2]]
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from training import extract as X  # noqa: E402

OUT = Path(sys.argv[1])


def _b(p):
    return str(p or "").replace("/", "\\").rsplit("\\", 1)[-1].lower()


def run_job(job):
    src, rec, label, kind, files, shard, nshards = job
    out = OUT / src / f"{rec}__{shard}.pkl"
    if out.exists():
        return str(out), 0, 0.0
    t0 = time.time()
    counts, procs, logons = Counter(), [], []
    n, tmin, tmax = 0, "", ""
    for f in files:
        if kind == "evtx":
            it = X.iter_evtx_shard(f, shard, nshards)
        elif kind == "otrf":
            it = X.iter_otrf(f)
        elif kind == "ndjson":
            it = X.iter_ndjson_gz(f)
        else:
            it = X.iter_splunk_xml(f)
        try:
            for ev in it:
                n += 1
                ch, eid = ev.get("Channel") or "", ev.get("EventID")
                counts[(ch, eid)] += 1
                t = str(ev.get("TimeCreated", ""))
                if t:
                    if not tmin or t < tmin:
                        tmin = t
                    if t > tmax:
                        tmax = t
                if (ch == "Microsoft-Windows-Sysmon/Operational" and eid == 1) or (ch == "Security" and eid == 4688):
                    img = str(ev.get("Image") or ev.get("NewProcessName") or "")
                    par = str(ev.get("ParentImage") or ev.get("ParentProcessName") or "")
                    cmd = str(ev.get("CommandLine") or "")[:400]
                    user = str(ev.get("User") or ev.get("SubjectUserName") or "")
                    lid = str(ev.get("LogonId") or ev.get("SubjectLogonId") or "")
                    integ = str(ev.get("IntegrityLevel") or ev.get("MandatoryLabel") or "")
                    procs.append((t, _b(img), _b(par), cmd, user.lower(), lid.lower(), integ, "s" if eid == 1 else "w"))
                elif ch == "Security" and eid == 4624:
                    logons.append((t, str(ev.get("TargetLogonId", "")).lower(), str(ev.get("LogonType", "")),
                                   str(ev.get("TargetUserName", "")).lower(), str(ev.get("IpAddress", ""))))
        except Exception as e:
            print(f"[!] {f}: {e}", file=sys.stderr)
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_suffix(".tmp")
    with open(tmp, "wb") as fh:
        pickle.dump({"source": src, "recording": rec, "label": label, "counts": dict(counts), "t0": tmin, "t1": tmax,
                     "procs": procs, "logons": logons, "n_events": n, "shard": shard, "nshards": nshards}, fh)
    os.replace(tmp, out)
    return str(out), n, time.time() - t0


if __name__ == "__main__":
    J = X.jobs()
    size = lambda j: sum(os.path.getsize(f) for f in j[4]) / j[6]
    J.sort(key=size, reverse=True)
    print(f"{len(J)} jobs", Counter(j[0] for j in J), flush=True)
    t = time.time(); tot = 0
    with Pool(int(os.environ.get("WORKERS", "8"))) as pool:
        for i, (o, n, dt) in enumerate(pool.imap_unordered(run_job, J, chunksize=1)):
            tot += n
            if dt > 30 or i % 50 == 0:
                print(f"{i + 1}/{len(J)} {o} {n} ev {dt:.0f}s total {tot} ev {time.time() - t:.0f}s", flush=True)
    print("done", tot, time.time() - t, flush=True)
