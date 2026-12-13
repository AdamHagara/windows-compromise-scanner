"""Single-file app entry point (WCS.exe).

Run without arguments: opens a small window (wcs/gui.py). Start exports the event logs of this machine,
scans them, shows a short summary and writes an interactive HTML report next to the program (a PDF on
request). With arguments it runs in the console; with paths it scans existing .evtx files, folders or
collector ZIPs instead.

  WCS.exe                      window; scan this computer (asks for administrator rights)
  WCS.exe --cli                the same in the console
  WCS.exe D:\\logs WCS_X.zip    scan saved logs
  WCS.exe --days 30 --out D:\\r also write report.json/.html/.md into D:\\r
  WCS.exe --pdf                also write the PDF report
"""
from __future__ import annotations

import argparse
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime
from pathlib import Path

from . import __version__

DATA = Path(__file__).parent / "data"
SIGMA_CACHE = DATA / "sigma_rules.pkl.xz"


def _frozen() -> bool:
    return bool(getattr(sys, "frozen", False))


def _say(msg=""):
    print(msg, flush=True)


def _attach_console():
    """WCS.exe is a window program; when started from cmd/PowerShell with arguments, print there."""
    if sys.platform != "win32" or not _frozen() or sys.stdout is not None:
        return
    import ctypes
    if ctypes.windll.kernel32.AttachConsole(-1):   # ATTACH_PARENT_PROCESS
        sys.stdout = open("CONOUT$", "w", encoding="utf-8", errors="replace")
        sys.stderr = sys.stdout


def _out_dir(wanted: str | None) -> Path:
    candidates = [Path(wanted)] if wanted else []
    candidates.append(Path(sys.executable).parent if _frozen() else Path.cwd())
    home = Path.home()
    candidates += [home / "Desktop", home / "Documents", home]
    for d in candidates:
        try:
            d.mkdir(parents=True, exist_ok=True)
            probe = d / ".wcs_write_test"
            probe.write_bytes(b"")
            probe.unlink()
            return d
        except OSError:
            continue
    return Path(tempfile.gettempdir())


def _load_sigma(path: str | None):
    from .sigma_engine import SigmaEngine
    src = Path(path) if path else SIGMA_CACHE
    if not src.exists():
        return None
    return SigmaEngine(src, min_level="low")   # the model was trained on hits of every level


def _open(path: Path):
    try:
        if sys.platform == "win32":
            os.startfile(str(path))  # noqa: S606
        elif sys.platform == "darwin":
            subprocess.Popen(["open", str(path)])
        else:
            subprocess.Popen(["xdg-open", str(path)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except Exception:
        pass


def open_report(path: Path):
    """Open an HTML report in the default browser (falls back to the file association)."""
    import webbrowser
    try:
        if webbrowser.open(Path(path).resolve().as_uri()):
            return
    except Exception:
        pass
    _open(path)


def report_base(out: Path, host: str) -> Path:
    """WCS_report_<host>_<date>: the report file name without extension."""
    stamp = datetime.now().strftime("%Y%m%d_%H%M")
    safe_host = "".join(c if c.isalnum() or c in "-_" else "_" for c in host)[:40]
    return out / f"WCS_report_{safe_host}_{stamp}"


def write_pdf(res, base: Path) -> Path:
    from .pdf_report import to_pdf
    pdf = base.with_suffix(".pdf")
    pdf.write_bytes(to_pdf(res))
    return pdf


def run(args, say=_say, on_stage=None, on_file=None, result=None) -> int:
    """Collect (if no paths), scan and write the HTML report (and the PDF with --pdf). say(text) gets the
    log, on_stage(n, text) the three steps, on_file(i, n, name) scan progress. Fills result["html"],
    result["pdf"] (None without --pdf), result["base"] and result["res"] when given."""
    result = {} if result is None else result

    def stage(n, text):
        say(f"\n[{n}/3] {text} ...")
        if on_stage:
            on_stage(n, text)

    from .collect import export, is_admin, is_windows
    from .report import to_html
    from .scanner import scan

    say(f"Windows Compromise Scanner {__version__}")
    t_all = time.time()
    tmp = None
    if args.paths:
        paths = args.paths
        host = Path(args.paths[0]).stem
    else:
        if not is_windows():
            say("No logs given. Without arguments this program scans the Windows computer it runs on.")
            return 2
        if not is_admin():   # WCS.exe asks for elevation itself (manifest); this covers `python -m wcs.app`
            say("Administrator rights are needed to read the Security and Sysmon logs.\n"
                 "Right-click WCS.exe and choose 'Run as administrator'.")
            return 1
        host = os.environ.get("COMPUTERNAME") or platform.node() or "host"
        tmp = Path(tempfile.mkdtemp(prefix="wcs_logs_"))
        stage(1, f"Exporting event logs{f' of the last {args.days} days' if args.days else ''}")
        t = time.time()

        def shown(e):
            st = {"exported": "ok", "not_present": "not on this computer"}.get(e["Status"], e.get("Error") or e["Status"])
            say(f"      {e['LogName']}: {st}")
        res_logs = export(tmp, days=args.days, progress=shown)
        if not any(e["Status"] == "exported" for e in res_logs):
            say("No event log could be exported.")
            return 1
        paths = [str(tmp)]
        say(f"      done in {time.time() - t:.0f} s")

    try:
        stage(2, "Loading rules")
        t = time.time()
        eng = None if args.no_sigma else _load_sigma(args.sigma)
        if eng is None and not args.no_sigma:
            say("      Sigma rules not found; built-in rules only. The model verdict is skipped, "
                 "because the model needs the Sigma results.")
        else:
            say(f"      {len(eng.rules) if eng else 0:,} Sigma rules in {time.time() - t:.1f} s")

        stage(3, "Scanning")
        t = time.time()
        last = [0.0]

        def prog(i, n, f):
            now = time.time()
            if now - last[0] > 0.5 or i == n - 1:
                last[0] = now
                if on_file:
                    on_file(i, n, f.name)
                else:
                    print(f"\r      file {i + 1} of {n}: {f.name[:50]:50}", end="", flush=True)

        res = scan(paths, eng, progress=prog, use_model=eng is not None)
        say(f"\n      {res.events:,} events in {time.time() - t:.0f} s")

        out = _out_dir(args.out)
        base = report_base(out, host)
        page = to_html(res)
        report = base.with_suffix(".html")
        report.write_text(page, encoding="utf-8")
        pdf = write_pdf(res, base) if getattr(args, "pdf", False) else None
        result.update(html=report, pdf=pdf, base=base, res=res)
        if args.out:
            from .report import to_json, to_markdown
            (out / "report.json").write_text(to_json(res), encoding="utf-8")
            (out / "report.html").write_text(page, encoding="utf-8")
            (out / "report.md").write_text(to_markdown(res), encoding="utf-8")
    finally:
        if tmp and not args.keep_logs:
            shutil.rmtree(tmp, ignore_errors=True)
        elif tmp:
            say(f"\nExported logs kept in {tmp}")
            result["logs"] = tmp

    if res.model:
        from .summary import band, score_text
        name, advice = band(res.model["score"])
        say(f"\nResult: {name}, suspicion score {score_text(res.model)}\n{advice}")
    else:
        v, why = res.verdict()
        say(f"\nResult (rules only): {v}\n{why}")
    say(f"\nReport: {report}" + (f"\nPDF: {pdf}" if pdf else "") + f"\nTotal time: {time.time() - t_all:.0f} s")
    if not args.no_open:
        open_report(report)
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="WCS", description="Windows Compromise Scanner: checks this computer's "
                                "event logs for signs of compromise and writes an HTML report.")
    p.add_argument("paths", nargs="*", help="saved .evtx files, folders or collector ZIPs (default: this computer)")
    p.add_argument("--days", type=int, default=0, help="only export events of the last N days")
    p.add_argument("--out", help="folder for the report; also writes report.json, report.html and report.md there")
    p.add_argument("--pdf", action="store_true", help="also write the report as PDF")
    p.add_argument("--sigma", help="Sigma rules folder or cache file instead of the bundled rules")
    p.add_argument("--no-sigma", action="store_true", help="built-in rules only (no model verdict)")
    p.add_argument("--no-open", action="store_true", help="do not open the report")
    p.add_argument("--keep-logs", action="store_true", help="keep the exported logs")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    p.add_argument("--gui", action="store_true", help="show the window (default when started without arguments)")
    p.add_argument("--cli", action="store_true", help="console only, no window")
    argv = sys.argv[1:] if argv is None else argv
    _attach_console()
    args = p.parse_args(argv)
    if args.gui or (not argv and not args.cli):
        try:
            from .gui import main as gui_main
        except ImportError:   # no tkinter: fall back to the console
            pass
        else:
            return gui_main(args)
    try:
        rc = run(args)
    except KeyboardInterrupt:
        rc = 130
    except Exception as e:  # show the error instead of closing the window
        import traceback
        traceback.print_exc()
        _say(f"\nError: {e}")
        rc = 1
    return rc


if __name__ == "__main__":
    sys.exit(main())
