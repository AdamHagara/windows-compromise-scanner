"""Convert exported Windows event XML (<Events><Event>...</Event>...) to normalized wcs events (gzip NDJSON).

Used for ATLASv2, whose Security and Sysmon logs are multi-GB XML exports, often a single line. The file is read
in chunks, so memory stays small. Object-access and filtering-platform audit events (4656/4658/4663/5156, ...)
make up most of the volume, carry no rule hits in our rule set and are dropped.

    python training/xml_convert.py OUT.ndjson.gz IN.xml [IN2.xml ...]
"""
from __future__ import annotations

import gzip
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from training.readers import _xml_event  # noqa: E402

DROP = {4656, 4658, 4660, 4663, 4670, 4690, 4703, 4907, 4957, 5152, 5154, 5156, 5157, 5158, 5447, 5379,
        4627, 4673, 4674}
CHUNK = 16 << 20
_EV = re.compile(r"<Event[ >].*?</Event>", re.S)
_EID = re.compile(r"<EventID[^>]*>(\d+)</EventID>")


def events(path):
    with open(path, encoding="utf-8-sig", errors="replace") as fh:
        buf = ""
        while True:
            chunk = fh.read(CHUNK)
            if not chunk:
                break
            buf += chunk
            last = 0
            for m in _EV.finditer(buf):
                last = m.end()
                s = m.group(0)
                e = _EID.search(s)
                if e and int(e.group(1)) in DROP:
                    continue
                ev = _xml_event(s, path)
                if ev:
                    yield ev
            buf = buf[last:]
            if len(buf) > 64 << 20:        # no event boundary in 64 MB: skip garbage
                buf = ""


def main():
    out, srcs = sys.argv[1], sys.argv[2:]
    n = 0
    with gzip.open(out + ".tmp", "wt", encoding="utf-8", compresslevel=3) as fh:
        for p in srcs:
            for ev in events(p):
                ev["_file"] = os.path.basename(p)
                fh.write(json.dumps(ev, ensure_ascii=False, separators=(",", ":")) + "\n")
                n += 1
    os.replace(out + ".tmp", out)
    print(f"{out}: {n} events")


if __name__ == "__main__":
    main()
