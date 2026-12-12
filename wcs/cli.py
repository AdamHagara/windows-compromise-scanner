"""Command line interface.

  python -m wcs scan <.evtx files, folders or collector .zip> [--sigma PATH] [--out DIR]
  python -m wcs evaluate <EVTX-ATTACK-SAMPLES folder> [--sigma PATH] [--out DIR]
"""
from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

from .model import SEVERITY_LABEL


def _load_sigma(args):
    if args.no_sigma or not args.sigma:
        return None
    from .sigma_engine import SigmaEngine
    t = time.time()
    eng = SigmaEngine(args.sigma, min_level="low")  # model features use all levels
    print(f"[i] Loaded {len(eng.rules)} Sigma rules in {time.time() - t:.1f} s "
          f"(skipped: {sum(eng.skipped.values())})", file=sys.stderr)
    return eng


def cmd_scan(args):
    from .report import to_html, to_json, to_markdown
    from .scanner import scan
    eng = _load_sigma(args)
    t = time.time()
    res = scan(args.paths, eng, sigma_report_level=args.sigma_level, progress=lambda i, n, f: print(f"\r[i] {i + 1}/{n} {f.name[:60]:60}",
                                                               end="", file=sys.stderr))
    print(f"\n[i] {res.events} events, {len(res.findings)} findings in {time.time() - t:.1f} s", file=sys.stderr)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "report.md").write_text(to_markdown(res), encoding="utf-8")
    (out / "report.json").write_text(to_json(res), encoding="utf-8")
    (out / "report.html").write_text(to_html(res), encoding="utf-8")
    v, why = res.verdict()
    if res.model:
        m = res.model
        from .ml import VERDICT_TEXT
        print(f"\nVERDICT: {m['verdict']} (suspicion score {m['score']:.0f}/100; review from 50, compromised from 90; "
              f"raw model output {m['probability']:.4f})\n{VERDICT_TEXT[m['verdict']]}")
        if m.get("insufficient_audit"):
            print(f"Insufficient audit data: only {m['n_process_events']} process-creation events (Sysmon 1 or 4688) in the "
                  "logs, too few to show an attack. Enable process-creation auditing and scan again.")
    print(f"\nRules only (not calibrated, many false alarms on clean machines): {v}\n{why}\nReport: {out}/report.html | report.md | report.json")


def cmd_evaluate(args):
    from .evaluate import evaluate
    eng = _load_sigma(args)
    evaluate(Path(args.dataset), eng, Path(args.out))


def main(argv=None):
    p = argparse.ArgumentParser(prog="wcs", description="Windows Compromise Scanner")
    sub = p.add_subparsers(dest="cmd", required=True)

    def common(sp):
        sp.add_argument("--sigma", help="folder with Sigma rules (e.g. sigma/rules/windows)")
        sp.add_argument("--no-sigma", action="store_true", help="built-in rules only")
        sp.add_argument("--sigma-level", default="medium", choices=list(SEVERITY_LABEL) + ["informational"],
                        help="minimum Sigma rule level (default: medium)")
        sp.add_argument("--out", default="wcs_report", help="output folder")

    s = sub.add_parser("scan", help="analyze the EVTX files of one machine")
    s.add_argument("paths", nargs="+")
    common(s)
    s.set_defaults(func=cmd_scan)

    e = sub.add_parser("evaluate", help="measure detection coverage on the EVTX-ATTACK-SAMPLES dataset")
    e.add_argument("dataset")
    common(e)
    e.set_defaults(func=cmd_evaluate)

    args = p.parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main()
