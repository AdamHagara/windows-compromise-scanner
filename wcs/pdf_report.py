"""PDF report (fpdf2, pure Python, so it fits into the single-file Windows app).

Same layout as the HTML report: black text on white, Source Sans 3, red only for critical findings,
no decoration. The verdict on top comes from the model when it is available, otherwise from the rules.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path

from fpdf import FPDF
from fpdf.enums import WrapMode, XPos, YPos
from fpdf.fonts import FontFace

from . import __version__
from .advice import advice
from .model import sev_rank, technique_name
from .report import ASSUMPTIONS, SEV_ORDER, _group, _mitre_matrix, _sev_counts

DATA = Path(__file__).parent / "data"
BLACK = (0, 0, 0)
RED = (227, 6, 19)            # #E30613, critical only
SANS, MONO = "SourceSans3", "SourceCodePro"
BASE = 10                     # body size in pt

MODEL_VERDICT = {"COMPROMISED": "Compromised", "UNCLEAR": "Unclear",
                 "NO SIGNS OF COMPROMISE": "No signs of compromise"}


@lru_cache(maxsize=1)
def _glyphs() -> tuple[frozenset, frozenset]:
    """Code points the bundled fonts can draw (they are subset to Latin)."""
    from fontTools.ttLib import TTFont
    sans = frozenset(TTFont(DATA / "SourceSans3-Regular.ttf").getBestCmap())
    mono = frozenset(TTFont(DATA / "SourceCodePro-Regular.ttf").getBestCmap())
    return sans, mono


def _clean(s, mono=False) -> str:
    ok = _glyphs()[1 if mono else 0]
    s = str(s).replace("\r\n", "\n").replace("\r", "\n").replace("\t", "    ")
    return "".join(c if (ord(c) in ok or c == "\n") else "?" for c in s)


def _ts(s: str) -> str:
    return s[:19].replace("T", " ") if s else ""


def _dt(s: str):
    try:
        return datetime.strptime(s[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
    except (ValueError, TypeError):
        return None


class _Doc(FPDF):
    def __init__(self):
        super().__init__(format="A4", unit="mm")
        self.set_margins(18, 16, 18)
        self.set_auto_page_break(True, margin=16)
        self.add_font(SANS, "", DATA / "SourceSans3-Regular.ttf")
        self.add_font(SANS, "B", DATA / "SourceSans3-Bold.ttf")
        self.add_font(MONO, "", DATA / "SourceCodePro-Regular.ttf")
        self.set_text_color(*BLACK)
        self.set_draw_color(*BLACK)
        self.c_margin = 0

    @property
    def width(self) -> float:
        return self.w - self.l_margin - self.r_margin

    def font(self, size=BASE, bold=False, mono=False):
        self.set_font(MONO if mono else SANS, "B" if bold and not mono else "", size)

    def para(self, text, size=BASE, bold=False, color=BLACK, gap=1.5, mono=False, lh=1.35):
        self.font(size, bold, mono)
        self.set_text_color(*color)
        self.multi_cell(0, size * 0.3528 * lh, _clean(text, mono), align="L", new_x=XPos.LMARGIN, new_y=YPos.NEXT,
                        wrapmode=WrapMode.CHAR if mono else WrapMode.WORD)
        self.set_text_color(*BLACK)
        self.ln(gap)

    def h2(self, text, need=60):
        if self.get_y() > self.h - need:    # keep a heading with what follows
            self.add_page()
        else:
            self.ln(9)
        self.para(text, size=16, bold=True, gap=3)

    def table(self, *args, **kw):
        kw.setdefault("borders_layout", "NONE")
        kw.setdefault("text_align", "LEFT")
        kw.setdefault("align", "LEFT")
        kw.setdefault("width", self.width)
        kw.setdefault("padding", (0.9, 3, 0.9, 0))
        kw.setdefault("line_height", BASE * 0.3528 * 1.3)
        kw.setdefault("v_align", "TOP")
        return super().table(*args, **kw)


def _sev_style(s):
    return FontFace(color=RED, emphasis="BOLD") if s == "critical" else None


# Bands of the 0-100 suspicion score. The model verdicts stay at 50 (UNCLEAR) and 90 (COMPROMISED).
BANDS = [
    (90, "Compromised", "Above every clean machine seen in validation. Treat this computer as compromised "
                        "until the findings are explained."),
    (70, "Highly suspicious", "Close to the scores of real attacks. Go through the critical and high findings "
                              "now."),
    (50, "Suspicious", "Signs that also occur on clean machines, such as software installs and admin work. "
                       "Review the findings."),
    (30, "Low suspicion", "A few signs that are common on clean machines. Check the findings only if something "
                          "looks unfamiliar."),
    (0, "No signs of compromise", "No pattern typical of an attack. This depends on log coverage; see Missing "
                                  "logs below."),
]


def band(score: float) -> tuple[str, str]:
    """(name, advice) for a suspicion score."""
    for lo, name, text in BANDS:
        if score >= lo:
            return name, text
    return BANDS[-1][1], BANDS[-1][2]


def score_text(m: dict) -> str:
    """Suspicion score 0-100 (wcs.ml.display_score): 50 = review, 90 = compromised. Not a probability."""
    return f"{int(m['score'])}/100"   # rounded down, so the shown number never crosses a band edge


def _verdict(res):
    """(headline, lead text, red?)"""
    if res.model:
        m = res.model
        label, advice = band(m["score"])
        lead = (f"Suspicion score {score_text(m)}. Bands: 0-29 no signs, 30-49 low, 50-69 suspicious, "
                f"70-89 highly suspicious, 90-100 compromised. The score is not a probability. {advice}")
        if m.get("smoking_guns"):
            lead += " Direct evidence of attack tools: " + "; ".join(m["smoking_guns"][:5]) + "."
        return f"{label}: {score_text(m)}", lead, m["score"] >= 90
    v, why = res.verdict()
    return v.capitalize(), why, v == "COMPROMISED"


def _timeline(pdf: _Doc, findings):
    """Findings over time in 60 equal bins; critical in red stacked on the rest in black."""
    pts = [(t.timestamp(), f.severity) for f in findings if sev_rank(f.severity) >= 1 and (t := _dt(f.timestamp))]
    if not pts:
        return False
    t0, t1 = min(p[0] for p in pts), max(p[0] for p in pts)
    if t1 == t0:
        t0, t1 = t0 - 1800, t1 + 1800
    nb = 60
    step = (t1 - t0) / nb
    crit, rest = [0] * nb, [0] * nb
    for t, sv in pts:
        i = min(nb - 1, int((t - t0) / step))
        (crit if sv == "critical" else rest)[i] += 1
    top = max(c + r for c, r in zip(crit, rest)) or 1
    pdf.font(8)
    lab_w = 12
    x0, y0, w, h = pdf.l_margin + lab_w, pdf.get_y() + 2, pdf.width - lab_w, 42
    base = y0 + h
    for v in (0, top):
        pdf.set_xy(pdf.l_margin, base - h * v / top - 1.6)
        pdf.cell(lab_w - 2, 3.2, f"{v:,}", align="R")
    bw = w / nb
    for i in range(nb):
        x = x0 + i * bw + 0.25
        bwid = max(0.3, bw - 0.5)
        if rest[i]:
            hh = h * rest[i] / top
            pdf.set_fill_color(*BLACK)
            pdf.rect(x, base - hh, bwid, hh, style="F")
        if crit[i]:
            hb = h * rest[i] / top
            hc = h * crit[i] / top
            pdf.set_fill_color(*RED)
            pdf.rect(x, base - hb - hc, bwid, hc, style="F")
    pdf.set_line_width(0.2)
    pdf.line(x0, base, x0 + w, base)
    span = t1 - t0
    fmt = "%Y-%m-%d %H:%M" if span < 2 * 86400 else "%Y-%m-%d" if span < 400 * 86400 else "%Y-%m"
    for k, al in ((0, "L"), (0.5, "C"), (1, "R")):
        t = datetime.fromtimestamp(t0 + span * k, tz=timezone.utc).strftime(fmt)
        cw = 40
        x = x0 + w * k - (0 if al == "L" else cw if al == "R" else cw / 2)
        pdf.set_xy(x, base + 1.2)
        pdf.cell(cw, 3.5, t, align=al)
    pdf.set_xy(pdf.l_margin, base + 7)
    pdf.para("Red: critical. Black: high, medium, low.", size=9)
    return True


def _todo(res, groups, n: int = 5):
    """Most severe findings with distinct advice, for the top of the report. Empty when the model sees no signs."""
    if res.model and res.model.get("score", 100) < 30:
        return []
    out, seen = [], set()
    for g in groups:   # sorted by severity, then hits
        if sev_rank(g["severity"]) < 3 or len(out) >= n:
            break
        text = advice(g["techniques"])
        if text not in seen:
            seen.add(text)
            out.append((g, text))
    return out


def to_pdf(res, max_groups: int = 150, max_examples: int = 3) -> bytes:
    from .rules import RULES
    groups = _group(res.findings)
    matrix = _mitre_matrix([f for f in res.findings if sev_rank(f.severity) >= 2])
    sev_counts = _sev_counts(res.findings)
    hosts = list(res.computers)
    host_label = hosts[0] if len(hosts) == 1 else f"{len(hosts)} hosts"
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    pdf = _Doc()
    pdf.set_title(f"Scan report: {host_label}")
    pdf.set_creator(f"Windows Compromise Scanner {__version__}")
    pdf.add_page()

    pdf.para(f"Scan report: {host_label}", size=22, bold=True, gap=0.5)
    pdf.para(f"Windows Compromise Scanner {__version__}, {now}")

    verdict, lead, red = _verdict(res)
    pdf.ln(5)
    pdf.para(verdict, size=28, bold=True, color=RED if red else BLACK, gap=1)
    pdf.para(lead, size=12)

    # ---------------------------------------------------------------- what to check first
    links: dict = {}   # rule id -> link to its details
    todo = _todo(res, groups)
    if todo:
        pdf.h2("What to check first")
        pdf.font()
        with pdf.table(col_widths=(62, pdf.width - 62), first_row_as_headings=False) as t:
            for g, text in todo:
                r = t.row()
                r.cell(_clean(g["title"]), style=FontFace(emphasis="BOLD", color=RED if g["severity"] == "critical"
                                                          else None), link=links.setdefault(g["rule_id"], pdf.add_link()))
                r.cell(_clean(text))

    # ---------------------------------------------------------------- summary
    pdf.h2("Summary")
    n_builtin = len({g["rule_id"] for g in groups if g["source"] == "builtin"})
    n_sigma = len({g["rule_id"] for g in groups if g["source"] == "sigma"})
    comps = ", ".join(hosts[:8]) + (f" and {len(hosts) - 8} more" if len(hosts) > 8 else "")
    rows = [("Hosts", comps or "-"),
            ("Log period", f"{_ts(res.first)} to {_ts(res.last)} UTC" if res.first else "-"),
            ("Evidence", f"{len(res.files)} EVTX files, {res.events:,} events, {len(res.channels)} channels"),
            ("Rules", f"{len(groups)} of {len(RULES) + res.sigma_rules:,} matched "
                      f"({n_builtin} built-in, {n_sigma} Sigma)")]
    notes = res.coverage_notes()
    if notes:
        rows.append(("Missing logs", "\n".join(notes)))
    pdf.font()
    with pdf.table(col_widths=(32, pdf.width - 32), first_row_as_headings=False) as t:
        for k, val in rows:
            r = t.row()
            r.cell(k, style=FontFace(emphasis="BOLD"))
            r.cell(_clean(val))

    pdf.ln(5)
    topn = max(sev_counts[s] for s in SEV_ORDER) or 1
    pdf.font(bold=True)
    lh = 6
    pdf.cell(28, lh, "Severity")
    pdf.cell(22, lh, "Findings", align="R", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    bar_x, bar_w = pdf.l_margin + 56, 90
    for s in SEV_ORDER[:4]:
        n = sev_counts[s]
        pdf.font(bold=s == "critical")
        pdf.set_text_color(*(RED if s == "critical" else BLACK))
        y = pdf.get_y()
        pdf.cell(28, lh, s)
        pdf.set_text_color(*BLACK)
        pdf.font()
        pdf.cell(22, lh, f"{n:,}", align="R")
        if n:
            pdf.set_fill_color(*(RED if s == "critical" else BLACK))
            pdf.rect(bar_x, y + 1.6, max(0.4, bar_w * n / topn), 2.8, style="F")
        pdf.set_xy(pdf.l_margin, y + lh)

    # ---------------------------------------------------------------- findings
    pdf.h2("Findings")
    pdf.font()
    if not groups:
        pdf.para("No findings.")
    else:
        with pdf.table(col_widths=(18, pdf.width - 18 - 16 - 14 - 34, 16, 14, 34)) as t:
            h = t.row()
            for c in ("Severity", "Rule", "Source", "Hits", "First seen (UTC)"):
                h.cell(c, align="R" if c == "Hits" else None)
            for g in groups[:max_groups]:
                links.setdefault(g["rule_id"], pdf.add_link())
                r = t.row()
                r.cell(g["severity"], style=_sev_style(g["severity"]))
                r.cell(_clean(g["title"]), link=links[g["rule_id"]])
                r.cell("built-in" if g["source"] == "builtin" else "Sigma")
                r.cell(f"{g['count']:,}", align="R")
                r.cell(_ts(g["first"]))
        if len(groups) > max_groups:
            pdf.ln(2)
            pdf.para(f"{len(groups) - max_groups} more rules matched. Run with --out to get report.json with all "
                     "of them.")

    # ---------------------------------------------------------------- timeline
    if any(sev_rank(f.severity) >= 1 for f in res.findings):
        pdf.h2("Timeline", need=95)
        _timeline(pdf, res.findings)

    # ---------------------------------------------------------------- ATT&CK
    if matrix:
        pdf.h2("ATT&CK techniques")
        pdf.font()
        with pdf.table(col_widths=(36, 20, pdf.width - 36 - 20 - 18, 18)) as t:
            h = t.row()
            for c in ("Tactic", "ID", "Technique", "Findings"):
                h.cell(c, align="R" if c == "Findings" else None)
            for tactic, techs in matrix:
                for j, (tid, n) in enumerate(techs.most_common()):
                    r = t.row()
                    r.cell(tactic if j == 0 else "")
                    r.cell(tid, link=f"https://attack.mitre.org/techniques/{tid.replace('.', '/')}/")
                    r.cell(_clean(technique_name(tid)))
                    r.cell(f"{n:,}", align="R")

    # ---------------------------------------------------------------- details
    shown = groups[:max_groups]
    if shown:
        pdf.h2("Details")
    for i, g in enumerate(shown):
        if pdf.get_y() > pdf.h - 55:
            pdf.add_page()
        elif i:
            pdf.ln(6)
        pdf.set_link(links[g["rule_id"]], page=pdf.page_no(), y=pdf.get_y())
        pdf.para(g["title"], size=12, bold=True, gap=0.8)
        pdf.para(g["explanation"], gap=1.5)
        pdf.para(f"What to check: {advice(g['techniques'])}", gap=1.5)
        files = [f.replace("\\", "/").rsplit("/", 1)[-1] for f in g["files"]]
        kv = [("Severity", g["severity"]),
              ("Rule", f"{g['rule_id']} ({'built-in' if g['source'] == 'builtin' else 'Sigma'})")]
        if g.get("author"):
            kv.append(("Author", g["author"]))
        if g["techniques"]:
            kv.append(("ATT&CK", "\n".join(f"{t} {technique_name(t)}" for t in g["techniques"])))
        kv += [("Hits", f"{g['count']:,}"),
               ("Seen", f"{_ts(g['first'])} to {_ts(g['last'])} UTC"),
               ("Hosts", ", ".join(g["computers"][:8]) or "-"),
               ("Log files", ", ".join(files[:4]) + (f" and {len(files) - 4} more" if len(files) > 4 else ""))]
        pdf.font()
        with pdf.table(col_widths=(24, pdf.width - 24), first_row_as_headings=False,
                       padding=(0.4, 3, 0.4, 0)) as t:
            for k, val in kv:
                r = t.row()
                r.cell(k, style=FontFace(emphasis="BOLD"))
                r.cell(_clean(val), style=_sev_style(val) if k == "Severity" else None)
        for ex in g["examples"][:max_examples]:
            lines = [f"# {_ts(ex.timestamp)} UTC  {ex.computer}  record {ex.record_id}"]
            width = max((len(k) for k in ex.evidence), default=0)
            for k, val in ex.evidence.items():
                sval = val if isinstance(val, str) else json.dumps(val, ensure_ascii=False)
                if len(sval) > 600:
                    sval = sval[:600] + " ..."
                lines.append(f"{k.ljust(width)}  {sval}")
            pdf.ln(1.5)
            pdf.para("\n".join(lines), size=7.5, mono=True, gap=0.5, lh=1.3)
        if g["count"] > min(len(g["examples"]), max_examples):
            pdf.para(f"{min(len(g['examples']), max_examples)} of {g['count']:,} events shown.", size=9)

    # ---------------------------------------------------------------- method
    pdf.h2("Method", need=50)
    pdf.para(f"Read {res.events:,} events from Windows event logs. Checked them against {len(RULES)} built-in "
             f"rules and {res.sigma_rules:,} SigmaHQ rules."
             + (" A gradient-boosted model trained on labelled attack and clean logs scores the rule matches "
                "and event counts; its score sets the verdict." if res.model else ""))
    pdf.para("It does not scan files like an antivirus. Malware that only sits on disk, or leaves no trace in "
             "the event logs, is not found.")
    pdf.para("Sigma rules: SigmaHQ (github.com/SigmaHQ/sigma), Detection Rule License 1.1. Rule authors are "
             "named with each Sigma finding and in THIRD_PARTY_NOTICES.txt.")

    # ---------------------------------------------------------------- limits
    pdf.h2("Limitations")
    for a in ASSUMPTIONS:
        pdf.para(f"- {a}", gap=1)
    if res.errors:
        pdf.ln(3)
        pdf.para("Read errors", size=12, bold=True)
        pdf.para("\n".join(res.errors[:50]), size=7.5, mono=True)
    return bytes(pdf.output())
