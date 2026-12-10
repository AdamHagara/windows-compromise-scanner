"""Sigma rule cache, string matching edge cases, PDF report and the app entry point."""
import textwrap

import pytest

from wcs.model import Finding
from wcs.scanner import ScanResult

SYSMON = "Microsoft-Windows-Sysmon/Operational"
RULE = """
    title: Test list values
    id: 22222222-2222-2222-2222-222222222222
    status: test
    level: high
    author: Jane Doe
    logsource: {product: windows, category: process_creation}
    detection:
      sel:
        Image|endswith: ['\\\\a.exe', '\\\\b.exe']
        CommandLine|contains: ['-enc', 'iex', 'download', 'bypass', 'hidden']
      exact:
        OriginalFileName: 'x.exe'
      condition: sel or exact
"""


def _ev(**kw):
    e = {"Channel": SYSMON, "EventID": 1, "Computer": "PC", "TimeCreated": "2026-12-07T10:00:00.000Z",
         "EventRecordID": 1, "_file": "x.evtx"}
    e.update(kw)
    return e


@pytest.fixture()
def engine(tmp_path):
    from wcs.sigma_engine import SigmaEngine
    (tmp_path / "rules").mkdir()
    (tmp_path / "rules" / "r.yml").write_text(textwrap.dedent(RULE))
    return SigmaEngine(tmp_path / "rules")


def test_list_values_and_case(engine):
    assert engine.match(_ev(Image=r"C:\T\A.EXE", CommandLine="powershell -ENC abc"))
    assert not engine.match(_ev(Image=r"C:\T\c.exe", CommandLine="powershell -enc abc"))
    assert not engine.match(_ev(Image=r"C:\T\a.exe", CommandLine="notepad"))
    # equality: '$' in the reference regex also accepts a final newline
    assert engine.match(_ev(OriginalFileName="X.EXE"))
    assert engine.match(_ev(OriginalFileName="x.exe\n"))
    assert not engine.match(_ev(OriginalFileName="xx.exe"))
    # wrong EventID: rule does not apply
    assert not engine.match(_ev(EventID=3, OriginalFileName="x.exe"))
    assert engine.match(_ev(OriginalFileName="x.exe"))[0].author == "Jane Doe"


def test_cache_roundtrip(engine, tmp_path):
    from wcs.sigma_engine import SigmaEngine
    engine.save(tmp_path / "c.pkl")
    loaded = SigmaEngine(tmp_path / "c.pkl")
    assert len(loaded.rules) == 1
    ev = _ev(Image=r"C:\T\b.exe", CommandLine="x bypass")
    assert [f.rule_id for f in loaded.match(ev)] == [f.rule_id for f in engine.match(ev)]
    with pytest.raises(ValueError):
        SigmaEngine(tmp_path / "c.pkl", min_level="info")   # cache holds only low and above


def test_pdf_report():
    from wcs.pdf_report import to_pdf
    res = ScanResult()
    res.files, res.events = ["a.evtx"], 3
    res.computers["PC1"] = 3
    res.first, res.last = "2026-12-07T10:00:00Z", "2026-12-07T11:00:00Z"
    res.findings = [Finding("WCS-001", "Test finding", "critical", ["T1003.001"], "Explanation.", "builtin",
                            "2026-12-07T10:00:00Z", "PC1", "a.evtx", 1, {"CommandLine": "x \u4e2d\u6587 y"}),
                    Finding("SIGMA:1", "Sigma finding", "medium", [], "Desc.", "sigma",
                            "2026-12-07T10:30:00Z", "PC1", "a.evtx", 2, {"Image": "c.exe"}, "Jane Doe")]
    pdf = to_pdf(res)
    assert pdf.startswith(b"%PDF") and len(pdf) > 5000


def test_app_without_logs(tmp_path, capsys):
    from wcs.app import main
    (tmp_path / "empty").mkdir()
    assert main([str(tmp_path / "empty"), "--no-sigma", "--no-open", "--out", str(tmp_path / "o")]) == 0
    assert list((tmp_path / "o").glob("WCS_report_*.html"))
    assert not list((tmp_path / "o").glob("WCS_report_*.pdf"))   # the PDF only on request
    assert main([str(tmp_path / "empty"), "--no-sigma", "--no-open", "--pdf", "--out", str(tmp_path / "p")]) == 0
    assert list((tmp_path / "p").glob("WCS_report_*.pdf"))


def test_advice():
    from wcs.advice import DEFAULT, advice
    assert "LSASS" in advice(["T1003.001"])
    assert "cleared" in advice(["T1070.001"])      # revoked ID mapped to T1685.005
    assert advice(["T9999"]) == DEFAULT
