"""Short summary (wcs/summary.py), interactive HTML report (wcs/html_report.py) and the summary window."""
import os
import re
import sys

import pytest

from wcs.model import Finding
from wcs.scanner import ScanResult


def _result(model=True):
    res = ScanResult()
    res.files, res.events = ["a.evtx"], 30
    res.computers["PC1"] = 20
    res.computers["PC2"] = 10
    res.first, res.last = "2026-12-07T10:00:00Z", "2026-12-07T12:00:00Z"
    res.findings = [
        Finding("WCS-001", "LSASS memory access", "critical", ["T1003.001"], "Sysmon 10, lsass.exe memory read. "
                "More text here.", "builtin", "2026-12-07T10:00:00Z", "PC1", "C:/l/a.evtx", 1,
                {"SourceImage": "C:\\t\\procdump.exe", "Note": "<script>alert(1)</script>"}),
        Finding("WCS-001", "LSASS memory access", "critical", ["T1003.001"], "Sysmon 10, lsass.exe memory read.",
                "builtin", "2026-12-07T10:05:00Z", "PC1", "C:/l/a.evtx", 2, {"SourceImage": "x.exe"}),
        Finding("SIGMA:1", "Encoded PowerShell", "high", ["T1059.001"], "Detects encoded commands.", "sigma",
                "2026-12-07T11:00:00Z", "PC2", "b.evtx", 3, {"CommandLine": "powershell -enc AAAA"}, "Jane Doe"),
        Finding("SIGMA:2", "Whoami", "medium", ["T1033"], "Discovery.", "sigma",
                "2026-12-07T11:30:00Z", "PC2", "b.evtx", 4, {"Image": "whoami.exe"}),
        Finding("SIGMA:3", "Low thing", "low", [], "Low.", "sigma", "2026-12-07T11:40:00Z", "PC2", "b.evtx", 5, {}),
    ]
    if model:
        res.model = {"score": 93.4, "verdict": "COMPROMISED", "smoking_guns": ["HackTool - Mimikatz"]}
    return res



def test_calm_result_reassures_and_shows_few_findings():
    from wcs.pdf_report import _todo, to_pdf
    from wcs.report import _group, to_html
    from wcs.summary import CALM_TITLE, summarize
    res = _result()
    res.findings.append(Finding("SIGMA:4", "Scheduled task", "medium", ["T1053.005"], "Task created.", "sigma",
                                "2026-12-07T11:50:00Z", "PC2", "b.evtx", 6, {}))
    res.model = {"score": 12.0, "verdict": "NO SIGNS OF COMPROMISE", "smoking_guns": []}
    s = summarize(res)
    assert s["calm"] and s["label"] == "No signs of compromise" and s["tone"] == "ok"
    assert "looks clean" in s["advice"] and len(s["top"]) == 3 and s["top_title"] == CALM_TITLE
    assert [t["rule_id"] for t in s["more"]] == ["SIGMA:4"]   # behind "Show more"
    assert "Show more (1)" in to_html(res)
    assert CALM_TITLE in to_html(res) and 0 < len(_todo(res, _group(res.findings))) <= 3
    assert to_pdf(res)[:4] == b"%PDF"
    res.model = {"score": 40.0, "verdict": "NO SIGNS OF COMPROMISE", "smoking_guns": ["HackTool - Mimikatz"]}
    assert not summarize(res)["calm"]   # direct evidence of attack tools is never played down

def test_summary_with_model():
    from wcs.summary import summarize
    s = summarize(_result())
    assert s["label"] == "Compromised" and s["score"] == 93 and s["tone"] == "bad"
    assert s["sev_counts"]["critical"] == 2 and s["sev_counts"]["low"] == 1
    assert [t["rule_id"] for t in s["top"]] == ["WCS-001", "SIGMA:1", "SIGMA:2"]   # low is left out
    assert s["more"] == []
    assert s["top"][0]["count"] == 2 and s["top"][0]["why"] == "Sysmon 10, lsass.exe memory read."
    assert "LSASS" in s["top"][0]["advice"]
    assert s["host"] == "2 hosts" and s["smoking_guns"] == ["HackTool - Mimikatz"]


def test_summary_rules_only_and_empty():
    from wcs.summary import summarize
    s = summarize(_result(model=False))
    assert s["score"] is None and s["rules_only"] and s["label"] == "Compromised"
    s = summarize(ScanResult())
    assert s["top"] == [] and s["tone"] == "ok" and s["host"] == "no events"


def test_band_edges():
    from wcs.summary import band, band_tone, score_text
    assert band(89.99)[0] == "Highly suspicious" and band(90)[0] == "Compromised"
    assert band(0)[0] == "No signs of compromise" and band_tone(55) == "warn"
    assert score_text({"score": 89.99}) == "89/100"


def test_one_line():
    from wcs.summary import one_line
    assert one_line("First sentence is long enough. Second.") == "First sentence is long enough."
    long = "word " * 100
    assert len(one_line(long, 50)) <= 50 and one_line(long, 50).endswith("\u2026")


@pytest.mark.parametrize("model", [True, False])
def test_html_report(model):
    from wcs.report import to_html
    page = to_html(_result(model))
    assert page.startswith("<!DOCTYPE html>") and page.rstrip().endswith("</html>")
    # self-contained: no external stylesheets, scripts, images or fonts
    assert not re.search(r"<(link|img|iframe)\b", page)
    assert not re.search(r"<script[^>]+src=", page)
    assert "url(http" not in page and "@import" not in page
    assert "<script>alert(1)</script>" not in page and "&lt;script&gt;alert(1)" in page
    assert page.count("<details class='f'") == 4
    assert "id='q'" in page and "data-tac='Credential_Access'" in page
    assert ("93" in page and "Compromised" in page) if model else "Rules only" in page


def test_html_report_without_findings():
    from wcs.report import to_html
    page = to_html(ScanResult())
    assert "No findings" in page and "<svg" in page   # gauge still drawn


def test_gauge_and_timeline():
    from wcs.html_report import gauge, timeline
    assert "93" in gauge(93, "Compromised") and "Rules only" in gauge(None, "x")
    svg = timeline(_result().findings)
    assert svg.count("<title>") >= 3 and "#C8102E" in svg
    assert timeline([]) == ""


@pytest.mark.skipif(sys.platform != "win32" and not os.environ.get("DISPLAY"), reason="needs a display")
def test_summary_window():
    import tkinter as tk
    from tkinter import ttk
    from wcs.gui import show_summary
    try:
        root = tk.Tk()
    except tk.TclError:
        pytest.skip("no display")
    try:
        f = tk.Frame(root)
        f.pack()
        s = show_summary(f, _result())
        root.update()
        texts = [w.cget("text") for w in f.winfo_children() if isinstance(w, tk.Label)]
        assert s["label"] in str(f.winfo_children()[0].winfo_children()[0].cget("text"))
        assert any(s["top_title"] in t for t in texts)
        res = _result()
        res.findings += [Finding(f"SIGMA:{10 + i}", f"Extra {i}", "medium", [], "x.", "sigma",
                                 "2026-12-07T11:50:00Z", "PC2", "b.evtx", 10 + i, {}) for i in range(6)]
        g = tk.Frame(root)
        g.pack()
        s = show_summary(g, res)
        more = [w for w in g.winfo_children() if isinstance(w, ttk.Button) and "Show more" in w.cget("text")]
        assert len(s["top"]) == 5 and len(s["more"]) == 4 and len(more) == 1
        more[0].invoke()
        root.update()
        assert not [w for w in g.winfo_children() if isinstance(w, ttk.Button) and "Show more" in str(w.cget("text"))]
    finally:
        root.destroy()


@pytest.mark.skipif(sys.platform != "win32" and not os.environ.get("DISPLAY"), reason="needs a display")
def test_keep_logs_checkbox(monkeypatch):
    import argparse
    import tkinter as tk
    from wcs import gui
    try:
        root = tk.Tk()
    except tk.TclError:
        pytest.skip("no display")
    try:
        args = argparse.Namespace(keep_logs=False)
        app = gui.App(root, args)
        monkeypatch.setattr(app, "work", lambda: None)
        monkeypatch.setattr(app, "poll", lambda: None)
        assert app.keep_logs.get() is False
        app.keep_logs.set(True)
        app.go()
        assert args.keep_logs is True
        assert not app.keep_cb.winfo_ismapped()
    finally:
        root.destroy()
