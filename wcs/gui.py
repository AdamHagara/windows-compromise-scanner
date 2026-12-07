"""Small window for WCS.exe: a Start button, progress, and the result with a button that opens the PDF."""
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


class App:
    def __init__(self, root: tk.Tk, args: argparse.Namespace):
        self.root, self.args = root, args
        self.q: queue.Queue = queue.Queue()
        self.pdf = None
        root.title("Windows Compromise Scanner")
        root.configure(bg="white")
        root.resizable(False, False)
        root.minsize(540, 0)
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
        tk.Label(f, text="Checks this computer's Windows event logs for signs of an attack and writes a "
                         "PDF report.", font=(FONT, 10), bg="white", justify="left",
                 wraplength=480).pack(anchor="w", pady=(4, 10))
        tk.Label(f, text="It only reads the logs. It changes nothing on this computer and sends nothing over "
                         "the internet. Takes a few minutes.", font=(FONT, 9), bg="white", justify="left",
                 wraplength=480).pack(anchor="w", pady=(0, 18))

        self.start = ttk.Button(f, text="Start", style="Big.TButton", command=self.go)
        self.start.pack(anchor="w")

        self.status = tk.Label(f, text="", font=(FONT, 10), bg="white", justify="left", wraplength=470)
        self.bar = ttk.Progressbar(f, length=470, mode="determinate", maximum=100)
        self.verdict = tk.Label(f, text="", font=(FONT, 22, "bold"), bg="white", justify="left")
        self.detail = tk.Label(f, text="", font=(FONT, 10), bg="white", justify="left", wraplength=470)
        self.buttons = tk.Frame(f, bg="white")
        ttk.Button(self.buttons, text="Open report", command=self.open_pdf).pack(side="left")
        ttk.Button(self.buttons, text="Show in folder", command=self.open_folder).pack(side="left", padx=8)
        tk.Label(f, text=f"Version {__version__}. Open source: {REPO}", font=(FONT, 8),
                 bg="white").pack(side="bottom", anchor="w", pady=(18, 0))
        self.frame = f

    # ------------------------------------------------------------------ worker
    def go(self):
        self.start.pack_forget()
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
        self.pdf = result.get("pdf")
        if rc != 0 or res is None:
            msg = ("Could not read the event logs. Run WCS.exe as administrator." if rc == 1
                   else "The scan did not finish.")
            return self.fail(msg)
        from .pdf_report import _verdict
        head, lead, red = _verdict(res)
        self.status.pack_forget()
        self.verdict.config(text=head, fg=RED if red else "black")
        self.verdict.pack(anchor="w")
        self.detail.config(text=f"{lead}\n\n{res.events:,} events checked. Report: {self.pdf}")
        self.detail.pack(anchor="w", pady=(4, 14))
        self.buttons.pack(anchor="w")
        self.open_pdf()

    def fail(self, text):
        self.bar.stop()
        self.bar.pack_forget()
        self.status.config(text=f"Error: {text}", fg=RED)
        self.status.pack(anchor="w")

    def open_pdf(self):
        if self.pdf:
            from .app import _open
            _open(self.pdf)

    def open_folder(self):
        if self.pdf:
            import subprocess
            import sys
            if sys.platform == "win32":
                subprocess.Popen(["explorer", "/select,", str(self.pdf)])
            else:
                from .app import _open
                _open(self.pdf.parent)


def main(args: argparse.Namespace) -> int:
    args.no_open = True   # the window opens the PDF itself
    root = tk.Tk()
    App(root, args)
    root.mainloop()
    return 0
