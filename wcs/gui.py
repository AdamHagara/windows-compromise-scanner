"""Small window for WCS.exe: a Start button, progress, then a short summary of the result with buttons that
open the full HTML report or save a PDF."""
from __future__ import annotations

import argparse
import queue
import threading
import sys
import tkinter as tk
from pathlib import Path
from tkinter import ttk

from . import __version__

RED = "#E30613"
FONT = "Segoe UI"
REPO = "github.com/AdamHagara/windows-compromise-scanner"
ICON = Path(__file__).parent / "data" / "wcs.png"
GREY = "#555B66"
LINE = "#E2E5EA"
WRAP = 560   # text width in pixels at 96 dpi; scaled with px() on high-dpi screens
SEV_COLOR = {"critical": "#C8102E", "high": "#E8590C", "medium": "#C99700", "low": "#3D7FB0", "info": "#8A8F98"}
TONE = {"bad": "#C8102E", "warn": "#C77700", "ok": "#2F855A"}


class App:
    def __init__(self, root: tk.Tk, args: argparse.Namespace):
        self.root, self.args = root, args
        self.q: queue.Queue = queue.Queue()
        self.q2: queue.Queue = queue.Queue()
        self.html = self.pdf = self.base = self.res = self.pdf_btn = self.logs = None
        root.title("Windows Compromise Scanner")
        root.configure(bg="white")
        root.resizable(False, False)
        root.minsize(620, 0)
        if ICON.exists():
            self._icon = tk.PhotoImage(file=str(ICON))
            root.iconphoto(True, self._icon)
        style = ttk.Style(root)
        style.theme_use("vista" if sys.platform == "win32" else "clam")
        style.configure("TButton", font=(FONT, 10), padding=(12, 5))
        style.configure("Big.TButton", font=(FONT, 12, "bold"), padding=(28, 9))
        style.configure("TProgressbar", thickness=8)

        f = tk.Frame(root, bg="white", padx=28, pady=24)
        f.pack(fill="both", expand=True)
        tk.Label(f, text="Windows Compromise Scanner", font=(FONT, 18, "bold"), bg="white").pack(anchor="w")
        self.intro = tk.Frame(f, bg="white")
        self.intro.pack(anchor="w", fill="x")
        tk.Label(self.intro, text="Checks this computer's Windows event logs for signs of an attack, shows a short "
                                  "summary and writes a detailed report.", font=(FONT, 10), bg="white",
                 justify="left", wraplength=px(root, WRAP)).pack(anchor="w", pady=(4, 10))
        tk.Label(self.intro, text="It only reads the logs. It changes nothing on this computer and sends nothing "
                                  "over the internet. Takes a few minutes.", font=(FONT, 9), bg="white",
                 justify="left", wraplength=px(root, WRAP)).pack(anchor="w", pady=(0, 18))

        self.start = ttk.Button(f, text="Start", style="Big.TButton", command=self.go)
        self.start.pack(anchor="w")
        self.keep_logs = tk.BooleanVar(value=bool(getattr(args, "keep_logs", False)))
        self.keep_cb = tk.Checkbutton(f, text="Keep the exported logs (as .evtx files, for later analysis)",
                                      variable=self.keep_logs, font=(FONT, 9), bg="white", activebackground="white",
                                      anchor="w")
        self.keep_cb.pack(anchor="w", pady=(10, 0))

        self.status = tk.Label(f, text="", font=(FONT, 10), bg="white", justify="left", wraplength=px(root, WRAP))
        self.bar = ttk.Progressbar(f, length=px(root, WRAP), mode="determinate", maximum=100)
        self.footer = tk.Label(f, text=f"Version {__version__}. Open source: {REPO}", font=(FONT, 8), bg="white")
        self.footer.pack(side="bottom", anchor="w", pady=(18, 0))
        self.frame = f

    # ------------------------------------------------------------------ worker
    def go(self):
        self.args.keep_logs = bool(self.keep_logs.get())
        self.start.pack_forget()
        self.keep_cb.pack_forget()
        self.status.config(text="Starting ...")
        self.status.pack(anchor="w")
        self.bar.pack(anchor="w", pady=(8, 0))
        self.bar.config(mode="indeterminate")
        self.bar.start(12)
        threading.Thread(target=self.work, daemon=True).start()
        self.root.after(100, self.poll)

    def work(self):
        from .app import run
        result: dict = {}
        try:
            rc = run(self.args, say=lambda s: None,
                     on_stage=lambda n, t: self.q.put(("stage", n, t)),
                     on_file=lambda i, n, name: self.q.put(("file", i, n)),
                     result=result)
            self.q.put(("done", rc, result))
        except Exception as e:  # shown in the window
            self.q.put(("error", str(e)))

    def poll(self):
        try:
            while True:
                msg = self.q.get_nowait()
                if msg[0] == "stage":
                    self.status.config(text=f"Step {msg[1]} of 3: {msg[2]} ...")
                elif msg[0] == "file":
                    _, i, n = msg
                    if str(self.bar.cget("mode")) != "determinate":
                        self.bar.stop()
                        self.bar.config(mode="determinate")
                    self.bar["value"] = 100 * (i + 1) / max(n, 1)
                elif msg[0] == "done":
                    return self.finish(msg[1], msg[2])
                elif msg[0] == "error":
                    return self.fail(msg[1])
        except queue.Empty:
            pass
        self.root.after(100, self.poll)

    # ------------------------------------------------------------------ result
    def finish(self, rc, result):
        self.bar.stop()
        self.bar.pack_forget()
        res = result.get("res")
        self.html, self.pdf, self.base = result.get("html"), result.get("pdf"), result.get("base")
        if rc != 0 or res is None:
            msg = ("Could not read the event logs. Run WCS.exe as administrator." if rc == 1
                   else "The scan did not finish.")
            return self.fail(msg)
        self.res = res
        self.status.pack_forget()
        self.intro.pack_forget()
        show_summary(self.frame, res, self, before=self.footer)
        self.logs = result.get("logs")
        if self.logs:
            tk.Label(self.frame, text=f"Exported logs kept in: {self.logs}", font=(FONT, 9), fg=GREY, bg="white",
                     justify="left", wraplength=px(self.root, WRAP)).pack(anchor="w", pady=(10, 0), before=self.footer)

    def fail(self, text):
        self.bar.stop()
        self.bar.pack_forget()
        self.status.config(text=f"Error: {text}", fg=RED)
        self.status.pack(anchor="w")

    def open_report(self):
        if self.html:
            from .app import open_report
            open_report(self.html)

    def save_pdf(self):
        """Write the PDF next to the HTML report (first click) and open it."""
        if self.pdf:
            from .app import _open
            return _open(self.pdf)
        self.pdf_btn.config(state="disabled", text="Writing PDF ...")

        def work():
            from .app import write_pdf
            try:
                self.q2.put(("ok", write_pdf(self.res, self.base)))
            except Exception as e:  # shown on the button
                self.q2.put(("error", str(e)))
        threading.Thread(target=work, daemon=True).start()
        self.root.after(100, self._pdf_done)

    def _pdf_done(self):
        try:
            kind, val = self.q2.get_nowait()
        except queue.Empty:
            return self.root.after(100, self._pdf_done)
        if kind == "ok":
            self.pdf = val
            self.pdf_btn.config(state="normal", text="Open PDF")
            from .app import _open
            _open(self.pdf)
        else:
            self.pdf_btn.config(state="normal", text="Save PDF")
            self.status.config(text=f"PDF failed: {val}", fg=RED)
            self.status.pack(anchor="w", before=self.footer)

    def open_folder(self):
        path = self.html or self.pdf
        if path:
            import subprocess
            if sys.platform == "win32":
                subprocess.Popen(["explorer", "/select,", str(path)])
            else:
                from .app import _open
                _open(path.parent)


def px(widget, n: int) -> int:
    """n pixels at 96 dpi, scaled like the text: wrap widths are in pixels, but fonts grow on high-dpi screens."""
    from tkinter import font
    line = font.Font(widget, font=(FONT, 10)).metrics("linespace")
    return int(n * max(1.0, line / 17))   # Segoe UI 10 pt is 17 px high at 96 dpi


def _sev_box(parent, sev: str, n: int):
    box = tk.Frame(parent, bg="white", highlightthickness=1, highlightbackground=LINE)
    tk.Frame(box, bg=SEV_COLOR[sev], width=5).pack(side="left", fill="y")
    inner = tk.Frame(box, bg="white", padx=10, pady=4)
    inner.pack(side="left")
    tk.Label(inner, text=f"{n:,}", font=(FONT, 15, "bold"), bg="white").pack(anchor="w")
    tk.Label(inner, text=sev, font=(FONT, 9), fg=GREY, bg="white").pack(anchor="w")
    return box


def _finding_row(parent, t: dict, wrap: int, **pack_kw):
    """One finding: severity badge, title with hit count, one line on what was seen."""
    row = tk.Frame(parent, bg="white")
    row.pack(anchor="w", fill="x", pady=3, **pack_kw)
    tk.Label(row, text=f" {t['severity'].upper()} ", font=(FONT, 8, "bold"), fg="white",
             bg=SEV_COLOR[t["severity"]], width=9).pack(side="left", anchor="n", pady=(2, 0))
    txt = tk.Frame(row, bg="white")
    txt.pack(side="left", padx=(8, 0), fill="x")
    hits = f"  ({t['count']:,}\u00d7)" if t["count"] > 1 else ""
    tk.Label(txt, text=t["title"] + hits, font=(FONT, 10, "bold"), bg="white", justify="left",
             wraplength=wrap - px(parent, 90)).pack(anchor="w")
    tk.Label(txt, text=t["why"], font=(FONT, 9), fg=GREY, bg="white", justify="left",
             wraplength=wrap - px(parent, 90)).pack(anchor="w")
    return row


def _scroll_list(parent, width: int, height: int):
    """(outer, inner): a fixed-height scrollable area, so a long list never makes the window taller than the screen."""
    outer = tk.Frame(parent, bg="white")
    cv = tk.Canvas(outer, width=width, height=height, bg="white", highlightthickness=0)
    sb = ttk.Scrollbar(outer, orient="vertical", command=cv.yview)
    inner = tk.Frame(cv, bg="white")
    inner.bind("<Configure>", lambda e: cv.configure(scrollregion=cv.bbox("all")))
    cv.create_window((0, 0), window=inner, anchor="nw")
    cv.configure(yscrollcommand=sb.set)
    cv.pack(side="left", fill="both", expand=True)
    sb.pack(side="right", fill="y")

    def wheel(e):
        cv.yview_scroll(-1 if (getattr(e, "num", 0) == 4 or e.delta > 0) else 1, "units")
    def on(_):
        for ev in ("<MouseWheel>", "<Button-4>", "<Button-5>"):
            cv.bind_all(ev, wheel)
    def off(_):
        for ev in ("<MouseWheel>", "<Button-4>", "<Button-5>"):
            cv.unbind_all(ev)
    outer.bind("<Enter>", on)
    outer.bind("<Leave>", off)
    return outer, inner


def show_summary(f: tk.Frame, res, app=None, before=None):
    """The short result view: verdict and score, severity counts, top five findings, report buttons.
    `app` (App or None) gets the button callbacks; without it the buttons do nothing (previews, tests)."""
    from .summary import summarize
    s = summarize(res)
    tone = TONE[s["tone"]]
    wrap = px(f, WRAP)
    kw = {"before": before} if before is not None else {}

    head = tk.Frame(f, bg="white")
    head.pack(anchor="w", fill="x", pady=(0, 2), **kw)
    tk.Label(head, text=s["label"], font=(FONT, 22, "bold"), fg=tone, bg="white").pack(side="left")
    if s["score"] is not None:
        tk.Label(head, text=f"  {s['score']}/100", font=(FONT, 16, "bold"), fg=GREY, bg="white").pack(side="left",
                                                                                                   anchor="s", pady=(0, 3))
    bar = tk.Frame(f, bg="white", height=8)
    bar.pack(anchor="w", fill="x", **kw)
    if s["score"] is not None:   # score bar: filled up to the score in the band colour
        cv = tk.Canvas(bar, width=wrap, height=px(f, 8), bg="#EEF0F3", highlightthickness=0)
        cv.create_rectangle(0, 0, wrap * s["score"] / 100, px(f, 8), fill=tone, width=0)
        cv.pack(anchor="w")
    tk.Label(f, text=s["advice"], font=(FONT, 10), bg="white", justify="left", wraplength=wrap).pack(
        anchor="w", pady=(8, 2), **kw)
    period = f", {s['first'][:10]} to {s['last'][:10]}" if s["first"] else ""
    tk.Label(f, text=f"{s['events']:,} events from {s['files']} log files on {s['host']}{period}.", font=(FONT, 9),
             fg=GREY, bg="white", justify="left", wraplength=wrap).pack(anchor="w", pady=(0, 12), **kw)

    sev = tk.Frame(f, bg="white")
    sev.pack(anchor="w", fill="x", pady=(0, 14), **kw)
    for i, name in enumerate(["critical", "high", "medium", "low"]):
        _sev_box(sev, name, s["sev_counts"][name]).grid(row=0, column=i, sticky="we", padx=(0 if i == 0 else 8, 0))
        sev.columnconfigure(i, weight=1, uniform="sev")

    tk.Label(f, text=s["top_title"] if s["top"] else "No findings of medium or higher severity.",
             font=(FONT, 11, "bold"), bg="white").pack(anchor="w", pady=(0, 4), **kw)
    for t in s["top"]:
        _finding_row(f, t, wrap, **kw)
    if s["more"]:
        more = ttk.Button(f, text=f"Show more ({len(s['more'])})")
        more.pack(anchor="w", pady=(6, 0), **kw)

        def expand():
            outer, inner = _scroll_list(f, wrap, px(f, 260))
            outer.pack(anchor="w", fill="x", pady=(4, 0), before=more)
            for t in s["more"]:
                _finding_row(inner, t, wrap - px(f, 20))
            more.destroy()
        more.configure(command=expand)

    btns = tk.Frame(f, bg="white")
    btns.pack(anchor="w", pady=(16, 0), **kw)
    cb = (lambda name: getattr(app, name)) if app else (lambda name: None)
    ttk.Button(btns, text="View full report", style="Big.TButton", command=cb("open_report")).pack(side="left")
    pdf_btn = ttk.Button(btns, text="Save PDF", command=cb("save_pdf"))
    pdf_btn.pack(side="left", padx=(10, 0))
    ttk.Button(btns, text="Show in folder", command=cb("open_folder")).pack(side="left", padx=(8, 0))
    if app:
        app.pdf_btn = pdf_btn
    return s


def main(args: argparse.Namespace) -> int:
    args.no_open = True   # the window shows a summary; the report opens from its button
    root = tk.Tk()
    App(root, args)
    root.mainloop()
    return 0
