"""Probe: score sliding time windows of lab-VM packages with the shipped model (max over windows).
usage: window_probe.py scan <zip> <out.pkl> | window_probe.py score <pkl>... """
import sys, pickle, bisect
sys.path.insert(0, ".")
from pathlib import Path

def do_scan(z, out):
    from wcs.sigma_engine import SigmaEngine
    from wcs.scanner import scan
    eng = SigmaEngine(str(Path("~/Claude/datasets/sigma/rules/windows").expanduser()), min_level="low")
    res = scan([z], eng, use_model=False)
    pickle.dump(res.records, open(out, "wb"))

def windows(recs, step, stride):
    recs = sorted((r for r in recs if r["t"]), key=lambda r: r["t"]); ts = [r["t"] for r in recs]
    out, t = [], ts[0]
    while t <= ts[-1]:
        a, b = bisect.bisect_left(ts, t), bisect.bisect_left(ts, t + step)
        if b > a: out.append((t, recs[a:b]))
        t += stride
    return out

def do_score(files):
    from wcs import ml
    from wcs.cmdline import score_records
    m = ml.load_model(); ctx = ml.context(m)
    for f in files:
        recs = pickle.load(open(f, "rb"))
        score_records(recs, m.get("cmd"))
        full = ml.probability(ml.aggregate(recs, ctx), m)
        row = [f"{full:.4f}"]
        for step in (900, 3600):
            ps = [ml.probability(ml.aggregate(w, ctx), m) for _, w in windows(recs, step, step // 2)]
            row += [f"max{step//60}m={max(ps):.4f}", f"p99={sorted(ps)[int(len(ps)*.99)-1 if len(ps)>1 else 0]:.4f}", f"n={len(ps)}"]
        print(Path(f).stem[:60], "full", *row, flush=True)

if sys.argv[1] == "scan": do_scan(sys.argv[2], sys.argv[3])
else: do_score(sys.argv[2:])
