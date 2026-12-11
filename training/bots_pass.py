"""Pull Windows event logs out of a pre-indexed Splunk BOTS dataset (.tgz) without Splunk.

Streams the archive (file path or '-' for stdin), gunzips every rawdata/journal.gz and keeps:
  - XmlWinEventLog events (<Event ...>...</Event>, Sysmon) -> <out>/<host>.xml, one event per line
  - classic WinEventLog records ("MM/DD/YYYY hh:mm:ss AM\nLogName=...") -> <out>/<host>.classic.jsonl
Events are de-duplicated per host by (channel, record number).

Usage: python training/bots_pass.py <botsvN.tgz|-> <out_dir>
"""
import gzip
import json
import re
import sys
import tarfile
import zlib
from pathlib import Path

XML_RE = re.compile(rb"<Event xmlns=[^\x00-\x08\x0b\x0c\x0e-\x1f]*?</Event>")
CLASSIC_RE = re.compile(rb"\d\d/\d\d/\d{4} \d\d:\d\d:\d\d [AP]M\r?\nLogName=[^\x00-\x08\x0b\x0c\x0e-\x1f]*")
COMP_RE = re.compile(rb"<Computer>([^<]*)</Computer>")
CHAN_RE = re.compile(rb"<Channel>([^<]*)</Channel>")
REC_RE = re.compile(rb"<EventRecordID>(\d+)</EventRecordID>")


def host_of(name: str) -> str:
    return re.sub(r"[^a-z0-9_-]", "_", name.split(".")[0].lower()) or "unknown"


class Out:
    def __init__(self, root: Path):
        self.root = root
        root.mkdir(parents=True, exist_ok=True)
        self.fh = {}
        self.seen = set()
        self.n = 0

    def write(self, host: str, kind: str, key, line: str):
        k = (host, kind, key)
        if k in self.seen:
            return
        self.seen.add(k)
        p = (host, kind)
        if p not in self.fh:
            if len(self.fh) >= 200:        # BOTS v1 has hundreds of host names: keep few files open
                q = next(iter(self.fh))
                self.fh.pop(q).close()
            self.fh[p] = open(self.root / f"{host}.{kind}", "a", encoding="utf-8")
        self.fh[p].write(line + "\n")
        self.n += 1

    def close(self):
        for f in self.fh.values():
            f.close()


def classic_record(b: bytes) -> tuple[str, dict] | None:
    txt = b.decode("utf-8", "replace").replace("\r\n", "\n")
    head, _, msg = txt.partition("\nMessage=")
    lines = head.split("\n")
    rec = {"_time": lines[0].strip()}
    for ln in lines[1:]:
        k, sep, v = ln.partition("=")
        if sep:
            rec[k.strip()] = v.strip()
    rec["Message"] = msg
    comp = rec.get("ComputerName", "")
    if not comp or "EventCode" not in rec:
        return None
    return host_of(comp), rec


def scan(data: bytes, out: Out):
    for m in XML_RE.finditer(data):
        ev = m.group(0)
        c, ch, r = COMP_RE.search(ev), CHAN_RE.search(ev), REC_RE.search(ev)
        if not c:
            continue
        key = ((ch.group(1) if ch else b"").decode("utf-8", "replace"), r.group(1).decode() if r else hash(ev))
        out.write(host_of(c.group(1).decode("utf-8", "replace")), "xml", key,
                  ev.decode("utf-8", "replace").replace("\n", " ").replace("\r", " "))
    for m in CLASSIC_RE.finditer(data):
        got = classic_record(m.group(0))
        if not got:
            continue
        host, rec = got
        key = (rec.get("LogName", ""), rec.get("RecordNumber") or hash(m.group(0)))
        out.write(host, "classic.jsonl", key, json.dumps(rec, ensure_ascii=False))


class _Collect:
    def __init__(self):
        self.items = []

    def write(self, host, kind, key, line):
        self.items.append((host, kind, key, line))


def _scan_journal(path, sink=None):
    """Stream-decompress one journal in 64 MB pieces; the last 1 MB of each piece is scanned again with the
    next one so no event is cut (repeats are removed by the per-host de-duplication)."""
    d = zlib.decompressobj(31)
    c = sink if sink is not None else _Collect()   # sink: write straight to the output (huge journals)
    tail = b""
    n = 0
    with open(path, "rb") as fh:
        while True:
            raw = fh.read(8 << 20)
            n += len(raw)
            parts = []
            buf = raw
            while buf:                       # journal.gz is many concatenated gzip members
                parts.append(d.decompress(buf))
                if d.eof:
                    buf = d.unused_data
                    d = zlib.decompressobj(31)
                else:
                    buf = b""
            data = tail + b"".join(parts)
            if len(data) > (64 << 20) or not raw:
                scan(data, c)
                tail = data[-(1 << 20):]
            else:
                tail = data
            if not raw:
                break
    return path, n, [] if sink is not None else c.items


def main():
    src, dst = sys.argv[1], Path(sys.argv[2])
    out = Out(dst)
    if Path(src).is_dir():       # extracted archive (tar xzf X.tgz --wildcards '*rawdata/journal*'): parallel
        from multiprocessing import Pool
        files = sorted((str(p) for p in Path(src).rglob("journal.gz")), key=lambda p: -Path(p).stat().st_size)
        big = [f for f in files if Path(f).stat().st_size > (400 << 20)]
        files = [f for f in files if f not in big]
        for f in big:      # a multi-GB journal would hold millions of events in a worker: stream it to disk
            path, n, _ = _scan_journal(f, out)
            print(f"{path} {n >> 20} MB -> total {out.n} events", flush=True)
        with Pool(int(__import__("os").environ.get("WORKERS", "4"))) as pool:
            for path, n, items in pool.imap_unordered(_scan_journal, files):
                for it in items:
                    out.write(*it)
                print(f"{path} {n >> 20} MB -> total {out.n} events", flush=True)
        out.close()
        return
    fobj = sys.stdin.buffer if src == "-" else open(src, "rb")
    with tarfile.open(fileobj=fobj, mode="r|gz") as tf:
        for ti in tf:
            if not ti.isfile() or not ti.name.endswith("rawdata/journal.gz"):
                continue
            raw = tf.extractfile(ti).read()
            try:
                data = gzip.decompress(raw)
            except (OSError, EOFError, zlib.error):
                d = zlib.decompressobj(31)
                data = d.decompress(raw)
            scan(data, out)
            print(f"{ti.name} {len(raw) >> 20} MB -> total {out.n} events", flush=True)
    out.close()


if __name__ == "__main__":
    main()
