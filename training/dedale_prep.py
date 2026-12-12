"""DEDALE (Inria, CC BY 4.0) Winlogbeat hourly bz2 files -> one gzip-ndjson part per (host, hour).

usage: dedale_prep.py SRC_DIR OUT_DIR [WORKERS]
Keeps only the fields the readers need (winlog channel/event id/provider/computer/record id/event data)
so the data shrinks about threefold. Parts are skipped when they already exist (incremental)."""
import bz2, gzip, json, os, sys
from multiprocessing import Pool
from pathlib import Path

SRC, OUT = Path(sys.argv[1]), Path(sys.argv[2])
KEEP = ("channel", "event_id", "provider_name", "computer_name", "record_id", "event_data", "user_data")


def convert(path):
    stem = path.name.replace(".jsonl.bz2", "")
    files = {}
    try:
        with bz2.open(path, "rt", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                try:
                    d = json.loads(line)
                    w = d["winlog"]
                except (ValueError, KeyError, TypeError):
                    continue
                host = str(w.get("computer_name", "")).split(".")[0].lower()
                if not host:
                    continue
                if host not in files:
                    p = OUT / host / (stem + ".jsonl.gz")
                    p.parent.mkdir(parents=True, exist_ok=True)
                    files[host] = (p, gzip.open(str(p) + ".tmp", "wt", compresslevel=3))
                rec = {"@timestamp": d.get("@timestamp", ""), "winlog": {k: w[k] for k in KEEP if k in w}}
                files[host][1].write(json.dumps(rec, separators=(",", ":")) + "\n")
    finally:
        for p, fh in files.values():
            fh.close()
            os.replace(str(p) + ".tmp", p)
    return stem


if __name__ == "__main__":
    OUT.mkdir(parents=True, exist_ok=True)
    todo = [p for p in sorted(SRC.glob("*.jsonl.bz2")) if not (OUT / ".done" / p.name).exists()]
    (OUT / ".done").mkdir(exist_ok=True)
    with Pool(int(sys.argv[3]) if len(sys.argv) > 3 else 4) as pool:
        for s in pool.imap_unordered(convert, todo):
            (OUT / ".done" / (s + ".jsonl.bz2")).touch()
            print("ok", s, flush=True)
