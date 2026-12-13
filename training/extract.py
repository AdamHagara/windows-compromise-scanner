"""Stage 1: run rules + feature flags over every event of every source, keep compact records.

Output: one pickle per job in OUT/<source>/<recording>__<shard>.pkl with
  {"source", "recording", "label", "records": [ {t, f, k, h, c, i}, ... ], "n_events", "channels"}
"""
from __future__ import annotations

import json
import os
import pickle
import sys
import time
from collections import Counter
from multiprocessing import Pool
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from evtx import PyEvtxParser  # noqa: E402

from training.readers import iter_ndjson_gz, iter_otrf, iter_splunk_xml  # noqa: E402
from wcs.features import event_record  # noqa: E402
from wcs.parser import normalize  # noqa: E402

D = Path(os.environ.get("WCS_DATA", "/home/user/data"))
OUT = Path(sys.argv[1] if len(sys.argv) > 1 else "/home/user/rec")
SIGMA = os.environ.get("WCS_SIGMA", "/home/user/sigma/rules/windows")
SHARD_EVENTS = 120_000

_eng = None
_bi = None


CACHE = Path(os.environ["WCS_SIGMA_CACHE"]) if os.environ.get("WCS_SIGMA_CACHE") else None


def _init():
    global _bi
    from wcs.rules import BuiltinEngine
    import warnings
    warnings.filterwarnings("ignore")
    _bi = BuiltinEngine()


def _sigma():
    global _eng
    if _eng is None:
        from wcs.sigma_engine import SigmaEngine
        _eng = SigmaEngine(SIGMA, min_level="low")
    return _eng


def _load_cache(src, rec, shard):
    """Sigma hits from an earlier extraction, keyed by (channel, position). None if not cached."""
    if CACHE is None:
        return None
    p = CACHE / src / f"{rec}__{shard}.pkl"
    if not p.exists():
        return None
    d = pickle.load(open(p, "rb"))
    out = {}
    for r in d["records"]:
        sh = [h for h in r["h"] if h[0] == "s"]
        if sh:
            out[(r["c"], r["i"])] = sh
    return out


def iter_evtx_shard(path, shard, nshards):
    p = PyEvtxParser(str(path))
    for idx, rec in enumerate(p.records_json()):
        if idx % nshards != shard:
            continue
        try:
            yield normalize(json.loads(rec["data"]), source=str(path))
        except Exception:
            continue


def _count_evtx(path):
    try:
        return sum(1 for _ in PyEvtxParser(str(path)).records())
    except Exception:
        return 0


def run_job(job):
    src, rec, label, kind, files, shard, nshards = job
    out = OUT / src / f"{rec}__{shard}.pkl"
    if out.exists():
        return str(out), 0, 0.0
    t0 = time.time()
    cache = _load_cache(src, rec, shard)
    records, n, chans, hosts = [], 0, Counter(), Counter()
    chan_idx = Counter()
    for f in files:
        if kind == "evtx":
            it = iter_evtx_shard(f, shard, nshards)
        elif kind == "otrf":
            it = iter_otrf(f)
        elif kind == "ndjson":
            it = iter_ndjson_gz(f)
        else:
            it = iter_splunk_xml(f)
        try:
            for ev in it:
                n += 1
                ch = ev.get("Channel") or ""
                chans[ch] += 1
                chan_idx[ch] += 1
                hosts[str(ev.get("Computer", "")).lower()] += 1
                pos = chan_idx[ch] * nshards + shard  # approximate position within channel
                try:
                    fnd = _bi.match(ev)
                except Exception:
                    fnd = []
                cached = None
                if cache is None:
                    try:
                        fnd += _sigma().match(ev)
                    except Exception:
                        pass
                else:
                    cached = cache.get((ch, pos))
                r = event_record(ev, fnd)
                if cached:
                    if r is None:
                        from wcs.features import _epoch
                        r = {"t": _epoch(ev.get("TimeCreated")), "f": [], "k": {}, "h": []}
                    r["h"].extend(cached)
                if r is not None:
                    r["c"] = ch
                    r["i"] = pos
                    r["host"] = str(ev.get("Computer", "")).lower()
                    records.append(r)
        except Exception as e:  # corrupted file
            print(f"[!] {f}: {e}", file=sys.stderr)
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_suffix(".tmp")
    with open(tmp, "wb") as fh:
        pickle.dump({"source": src, "recording": rec, "label": label, "records": records, "n_events": n,
                     "channels": dict(chans), "hosts": dict(hosts), "shard": shard, "nshards": nshards}, fh)
    os.replace(tmp, out)
    return str(out), n, time.time() - t0


def _safe(s):
    return "".join(c if c.isalnum() or c in "-_." else "_" for c in s)[:150]


# COMISET "real environment" host that ran Atomic Red Team on 2022-07-05 (Mimikatz over PsExec, gsecdump,
# reg save HKLM\SAM): an attacked machine, not a clean one.
COMISET_ATTACKED = {"desktop-mh88805"}


# Splunk BOTS: Windows hosts whose own logs show the attacker (PowerShell Empire stagers, hdoor.exe,
# "svcvnc" account, ...). Checked by reading every host's command lines.
BOTS_ATTACKED = {"bots3": {"fyodor-l", "abungst-l", "bstoll-l"},
                 "bots2": {"wrk-klagerf", "wrk-btun", "venus", "mercury"},
                 # BOTS v1: Cerber ransomware victim; web server attacked through Joomla (3791.exe dropped)
                 "bots1": {"we8105desk", "we1149srv"}}
# bots3 sepm: Symantec server, a few hundred AV console records. bots2 wrk-aturing: the BOTS v2 insider
# (data theft through normal tools): neither clearly clean nor attacked in its event logs.
BOTS_SKIP = {"bots3": {"sepm"}, "bots2": {"wrk-aturing"}}
# BOTS v1: only the two real attacked hosts are used (see the check in jobs()); no clean host is usable.


def jobs():
    J = []
    # attack sources ------------------------------------------------------------------------------
    for src, root in [("evtx_attack_samples", D / "EVTX-ATTACK-SAMPLES"),
                      ("evtx_to_mitre", D / "EVTX-to-MITRE-Attack"),
                      ("hayabusa_yamato", D / "hayabusa-sample-evtx/YamatoSecurity"),
                      ("deepbluecli", D / "hayabusa-sample-evtx/DeepBlueCLI")]:
        for f in sorted(root.rglob("*.evtx")):
            if f.name.startswith("many-events"):
                continue  # DeepBlueCLI performance samples, not attacks
            rel = str(f.relative_to(root))
            J.append((src, _safe(rel), 1, "evtx", [str(f)], 0, 1))
    for d in sorted((D / "otrf_x").iterdir()):
        files = sorted(str(x) for x in d.rglob("*.json"))
        if files:
            J.append(("otrf", _safe(d.name), 1, "otrf", files, 0, 1))
    # OTRF compound campaigns (APT29 eval days 1-2, APT3 Empire/CALDERA, LSASS campaigns), one file per attacked host
    croot = D / "otrf_campaigns"
    if croot.exists():
        for f in sorted(croot.glob("*.json")):
            J.append(("otrf_campaign", _safe(f.stem), 1, "otrf", [str(f)], 0, 1))
    sroot = D / "splunk_arc/x/datasets"
    by_dir = {}
    for f in sorted(sroot.rglob("*.log")):
        try:
            head = open(f, encoding="utf-8", errors="replace").read(200).lstrip()
        except OSError:
            continue
        if not head.startswith("<Event"):
            continue
        by_dir.setdefault(f.parent, []).append(str(f))
    for d, files in sorted(by_dir.items()):
        J.append(("splunk", _safe(str(d.relative_to(sroot))), 1, "splunk", files, 0, 1))
    # Atomic-EVTX (arniki): 1,064 Atomic Red Team tests on one Windows 10 machine, ART artefacts removed.
    aroot = D / "atomic-evtx/attacks_by_category_atomic_removed"
    if aroot.exists():
        by_test = {}
        for f in sorted(aroot.rglob("*.evtx")):
            test = f.name.split("_")[0]          # e.g. T1119-1
            by_test.setdefault((f.parent, test), []).append(str(f))
        for (d, test), files in sorted(by_test.items()):
            J.append(("atomic_evtx", _safe(f"{d.relative_to(aroot)}/{test}"), 1, "evtx", files, 0, 1))
    broot = D / "atomic-evtx/benign_activity_logs"
    if broot.exists():
        for f in sorted(broot.glob("*.evtx")):
            n = _count_evtx(f)
            k = max(1, -(-n // SHARD_EVENTS))
            for s in range(k):
                J.append(("benign_atomic-evtx-win10", _safe(f.name), 0, "evtx", [str(f)], s, k))
    # benign machines -----------------------------------------------------------------------------
    for m in sorted((D / "baseline").iterdir()):
        if not m.is_dir():
            continue
        for f in sorted(m.rglob("*.evtx")):
            n = _count_evtx(f)
            if n == 0:
                continue
            k = max(1, -(-n // SHARD_EVENTS))
            for s in range(k):
                J.append(("benign_" + m.name, _safe(str(f.relative_to(m))), 0, "evtx", [str(f)], s, k))
    # COMISET real environment: university lab PCs, no attacks (comiset_convert.py output, per host)
    for split, prefix in (("comiset_real", "benign_comiset-"), ("comiset_lab", "comiset_lab_")):
        root = D / split
        if not root.exists():
            continue
        by_host = {}
        for f in sorted(root.glob("*.ndjson.gz")):
            by_host.setdefault(f.name.split("__")[0], []).append(str(f))
        for host, files in sorted(by_host.items()):
            name = host.split(".")[0]
            label = 1 if split == "comiset_lab" or name in COMISET_ATTACKED else 0
            src = prefix + name if label == 0 else ("comiset_lab" if split == "comiset_lab" else "comiset_attacked")
            for s, f in enumerate(files):
                J.append((src, _safe(name), label, "ndjson", [f], s, len(files)))
    # ATLASv2 (two Windows 7 hosts): four benign days per host = clean machines, ten attack scenarios = attacks
    aroot = D / "atlasv2"
    if aroot.exists():
        for f in sorted(aroot.glob("*.ndjson.gz")):
            n = f.name.split(".")[0]
            if n.startswith("benign_"):
                J.append(("benign_atlasv2-" + n.split("_")[1], n, 0, "ndjson", [str(f)], 0, 1))
            elif n.startswith("attack_"):
                J.append(("atlasv2", n, 1, "ndjson", [str(f)], 0, 1))
    # Splunk BOTS v2/v3 (bots_pass.py + bots_convert.py): one file per Windows host. Hosts with attacker
    # activity in their own logs are attacked machines; the other workstations of the same company are clean.
    for ver_dir in sorted((D / "bots").glob("bots*")):
        for f in sorted(ver_dir.glob("*.ndjson.gz")):
            host = f.name.split(".")[0]
            if f.stat().st_size < 20_000 or host in BOTS_SKIP.get(ver_dir.name, ()):
                continue
            if ver_dir.name == "bots1" and host not in BOTS_ATTACKED["bots1"]:
                continue   # v1 holds ~1,760 generated "weNNNNsrv" servers (identical 400 KB logs): not real machines
            name = f"{ver_dir.name}-{host}"
            if host in BOTS_ATTACKED.get(ver_dir.name, ()):
                J.append(("bots", name, 1, "ndjson", [str(f)], 0, 1))
            else:
                J.append(("benign_" + name, name, 0, "ndjson", [str(f)], 0, 1))
    # Splunk attack_data Windows logs of 20 MB or more (same recordings as "splunk", merged in train.py)
    sroot = D / "splunk_big/x/datasets"
    if sroot.exists():
        by_dir = {}
        for f in sorted(sroot.rglob("*.log")):
            by_dir.setdefault(f.parent, []).append(str(f))
        for d, files in sorted(by_dir.items()):
            J.append(("splunk_big", _safe(str(d.relative_to(sroot))), 1, "splunk", files, 0, 1))
    # DEDALE (Inria, CC BY 4.0): clean workstations of the first two benign weeks (dedale_prep.py output).
    # The 30 clients share one image and one user-behaviour generator, so every fourth client is used:
    # eight machines are enough to represent the testbed without letting it dominate the clean side.
    droot = D / "dedale_x"
    if droot.exists():
        hosts = sorted((h for h in droot.iterdir() if h.is_dir() and h.name.startswith("client")),
                       key=lambda h: int(h.name[6:]))
        for h in hosts[::4]:
            files = sorted((str(f) for f in h.glob("*.jsonl.gz")), key=lambda f: Path(f).name.split("_")[2])
            if files:
                J.append(("benign_dedale-" + h.name, h.name, 0, "otrf", files, 0, 1))
    # GAMBiT Experiment 2, participant E02P01 (gambit_prep.py): the four hosts the attacker's Kali log names (domain controller,
    # mail, file server, IT workstation) after the first attacker command are attacked hosts; the logs of seven hosts before
    # that moment (the same four plus three untouched ones) are clean machines. Same image and user simulator: few machines.
    groot = D / "gambit_x"
    if groot.exists():
        for h in ("site-dc", "site-mail", "site-file", "it-win10-1"):
            files = sorted(str(f) for f in (groot / "post" / h).glob("*.jsonl.gz"))
            if files:
                J.append(("gambit", f"gambit-{h}", 1, "otrf", files, 0, 1))
        for h in ("site-dc", "site-mail", "site-file", "it-win10-1", "fin-win10-2", "sales-win10-3", "dev-win10-1"):
            files = sorted(str(f) for f in (groot / "pre" / h).glob("*.jsonl.gz"))
            if files:
                J.append(("benign_gambit-" + h, f"gambit-{h}", 0, "otrf", files, 0, 1))
    # GAMBiT E02P32: another participant on the same network. Only the domain controller was reached by the attacker
    # (RDP from 2025-02-02 16:18 EST); its later logs are the attacked host, four hosts before that are clean machines.
    g2 = D / "gambit_x32"
    if g2.exists():
        files = sorted(str(f) for f in (g2 / "post" / "site-dc").glob("*.jsonl.gz"))
        if files:
            J.append(("gambit", "gambit-p32-site-dc", 1, "otrf", files, 0, 1))
        for h in ("site-dc", "site-mail", "it-win10-1", "dev-win10-1"):
            files = sorted(str(f) for f in (g2 / "pre" / h).glob("*.jsonl.gz"))
            if files:
                J.append(("benign_gambit-p32-" + h, f"gambit-p32-{h}", 0, "otrf", files, 0, 1))
    # Lab-VM pairs (vm/run-pairs.sh): one attack package per directory; the clean twins are baseline/labvm-pairN
    proot = D / "labvm_pairs"
    if proot.exists():
        for d in sorted(proot.iterdir()):
            files = sorted(str(x) for x in d.glob("*.evtx"))
            if files:
                J.append(("labvm_pairs", _safe(d.name), 1, "evtx", files, 0, 1))
    vm = D / "vm"
    if vm.exists():
        for f in sorted(vm.rglob("*.evtx")):
            J.append(("vm_adam", _safe(f.name), 0, "evtx", [str(f)], 0, 1))
    return J


if __name__ == "__main__":
    J = jobs()
    skip = tuple(x for x in os.environ.get("WCS_SKIP", "").split(",") if x)
    if skip:
        J = [j for j in J if not j[0].startswith(skip)]
    size = lambda j: sum(os.path.getsize(f) for f in j[4]) / j[6]
    J.sort(key=size, reverse=True)
    print(f"{len(J)} jobs", Counter(j[0] for j in J), flush=True)
    t = time.time()
    tot = 0
    with Pool(int(os.environ.get("WORKERS", "4")), initializer=_init) as pool:
        for i, (o, n, dt) in enumerate(pool.imap_unordered(run_job, J, chunksize=1)):
            tot += n
            if dt > 30 or i % 50 == 0:
                print(f"{i + 1}/{len(J)} {o} {n} ev {dt:.0f}s total {tot} ev {time.time() - t:.0f}s", flush=True)
    print("done", tot, time.time() - t)
