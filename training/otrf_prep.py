"""Unpack OTRF Security-Datasets into the layout extract.py reads.

  DATA/otrf_x/<recording>/*.json        atomic/windows/*/host archives, one directory per recording
  DATA/otrf_campaigns/<campaign>__<host>.json   compound campaigns split per Windows host (whole attacked hosts)

Campaigns: APT29 evaluation day 1 and 2, APT3 (Empire, CALDERA), Metasploit LSASS campaigns 01-07.
A host is kept when it has at least MIN_EVENTS events; for an LSASS campaign and CALDERA only the largest host (the
victim workstation) is kept.

    python training/otrf_prep.py Security-Datasets/datasets DATA
"""
from __future__ import annotations

import io
import json
import sys
import tarfile
import zipfile
from collections import Counter
from pathlib import Path

MIN_EVENTS = 1000
CAMPAIGNS = {"apt29_day1": "compound/apt29/day1/apt29_evals_day1_manual.zip",
             "apt29_day2": "compound/apt29/day2/apt29_evals_day2_manual.zip",
             "apt3_empire": "compound/windows/apt3/empire_apt3.tar.gz",
             "apt3_caldera": "compound/windows/apt3/caldera_attack_evals_round1_day1_2019-10-20201108.tar.gz"}
CAMPAIGNS.update({f"lsass_{i:02d}": f"compound/LSASS_campaign_{i:02d}/*_lsass_memory_dump.zip" for i in range(1, 8)})


def members(path: Path):
    """(name, bytes) of every JSON member of a zip or tar.gz archive."""
    if path.suffix.lower() == ".zip":
        with zipfile.ZipFile(path) as z:
            for n in z.namelist():
                if n.lower().endswith(".json"):
                    yield n, z.read(n)
    else:
        with tarfile.open(path) as t:
            for m in t:
                if m.isfile() and m.name.lower().endswith(".json"):
                    yield m.name, t.extractfile(m).read()


def host_of(line: bytes) -> str | None:
    try:
        d = json.loads(line)
    except ValueError:
        return None
    w = d.get("winlog") if isinstance(d.get("winlog"), dict) else {}
    h = d.get("Hostname") or d.get("computer_name") or w.get("computer_name") or d.get("host") or ""
    if isinstance(h, dict):
        h = h.get("name", "")
    return str(h).split(".")[0].lower() or None


def main(src: Path, data: Path) -> None:
    out = data / "otrf_x"
    for a in sorted((src / "atomic/windows").glob("*/host/*")):
        if not a.is_file() or not (a.name.endswith(".zip") or a.name.endswith(".tar.gz")):
            continue
        name = a.name.removesuffix(".zip").removesuffix(".tar.gz")
        d = out / name
        if d.exists():
            continue
        d.mkdir(parents=True)
        for i, (n, b) in enumerate(members(a)):
            (d / f"{i:02d}_{Path(n).name}").write_bytes(b)
    cout = data / "otrf_campaigns"
    cout.mkdir(parents=True, exist_ok=True)
    for camp, pat in CAMPAIGNS.items():
        files = sorted(src.glob(pat))
        if not files:
            print("missing", camp, pat)
            continue
        by_host: dict[str, list[bytes]] = {}
        for f in files:
            for _, b in members(f):
                for line in io.BytesIO(b):
                    h = host_of(line)
                    if h:
                        by_host.setdefault(h, []).append(line.rstrip(b"\n"))
        counts = Counter({h: len(v) for h, v in by_host.items()})
        keep = [counts.most_common(1)[0][0]] if camp.startswith(("lsass", "apt3_caldera")) else \
            [h for h, n in counts.items() if n >= MIN_EVENTS]
        print(camp, dict(counts.most_common(10)), "keep", keep)
        for h in keep:
            (cout / f"{camp}__{h}.json").write_bytes(b"\n".join(by_host[h]) + b"\n")


if __name__ == "__main__":
    main(Path(sys.argv[1]), Path(sys.argv[2]))
