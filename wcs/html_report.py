"""Self-contained HTML report.

Black text on white, Source Sans 3 (embedded, SIL OFL), tables and two server-side charts.
Red marks critical findings. No scripts and no network access.
"""
from __future__ import annotations

import base64
import html
import json
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .model import sev_rank, technique_name

SEV_ORDER = ["critical", "high", "medium", "low", "info"]

CSS = r"""
@font-face{font-family:"Source Sans 3";font-weight:200 900;font-style:normal;src:url(data:font/woff2;base64,__FONT__) format("woff2")}
html{-webkit-text-size-adjust:100%}
body{margin:0;background:#fff;color:#000;font:17px/1.5 "Source Sans 3","Segoe UI",Arial,sans-serif}
.w{max-width:1080px;margin:0 auto;padding:32px 24px 48px}
code,pre,.m{font-family:Consolas,"DejaVu Sans Mono",Menlo,monospace;font-size:14px}
a{color:#000}
h1{font-size:36px;line-height:1.15;margin:0 0 4px}
h2{font-size:27px;line-height:1.2;margin:64px 0 14px}
h3{font-size:20px;margin:0 0 6px}
p{margin:6px 0}
table{border-collapse:collapse;width:100%}
th,td{text-align:left;vertical-align:top;padding:5px 16px 5px 0}
th{font-weight:700;white-space:nowrap;padding-bottom:10px}
td.n,th.n{text-align:right;font-variant-numeric:tabular-nums}
.kv th{width:160px;padding-bottom:5px}
.crit{color:#E30613;font-weight:700}
.big{font-size:44px;font-weight:700;line-height:1.1;margin:36px 0 8px}
.lead{font-size:20px;max-width:800px;margin:0}
.sevt td{padding:7px 16px 7px 0;vertical-align:middle}
.sevt{width:auto;margin-top:24px}.sevt .bar{width:440px}
.bar i{display:block;height:16px;background:#000}
.bar i.c{background:#E30613}
.chart{margin:8px 0 4px}
.chart svg{display:block;width:100%;height:auto;min-width:560px}
.chart text{font:13px "Source Sans 3","Segoe UI",Arial,sans-serif;fill:#000}
.legend{font-size:15px;margin:6px 0 0}
.scroll{overflow-x:auto}
pre{margin:8px 0 16px;padding:0 0 0 18px;white-space:pre-wrap;word-break:break-all}
dl{margin:6px 0 10px;display:grid;grid-template-columns:120px 1fr;gap:2px 12px}
dt{font-weight:700}dd{margin:0}
.det{margin-top:48px}
ul{margin:4px 0;padding-left:24px}li{margin:4px 0}
@media (max-width:640px){.w{padding:20px 14px}.big{font-size:36px}h1{font-size:28px}h2{font-size:23px}.kv th{width:110px}.hide{display:none}dl{grid-template-columns:1fr}dt{margin-top:6px}.sevt .bar{width:150px}}
@media print{.w{max-width:none;padding:0}a{text-decoration:none}h2{break-after:avoid}}
"""


def _e(s) -> str:
    return html.escape(str(s), quote=True)


def _ts(s: str) -> str:
    return s[:19].replace("T", " ") if s else ""


def _dt(s: str):
    try:
        return datetime.strptime(s[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
    except (ValueError, TypeError):
        return None


def _sev(s: str) -> str:
    return f"<span class='crit'>{s}</span>" if s == "critical" else s


def _anchor(rid: str) -> str:
    return "r-" + "".join(c if c.isalnum() or c in "-_" else "-" for c in rid)


def _font_css() -> str:
    f = Path(__file__).with_name("data") / "SourceSans3-latin.woff2"
    if not f.exists():
        return CSS.split("\n", 2)[2]
    return CSS.replace("__FONT__", base64.b64encode(f.read_bytes()).decode())


def _nice(v: int) -> int:
    for m in (2, 4, 6, 8, 10, 15, 20, 30, 40, 60, 80, 100, 150, 200, 300, 400, 600, 800, 1000, 1500, 2000, 3000, 5000, 10000):
        if m >= v:
            return m
    return v


def _chart(findings) -> str:
    """Server-side SVG: findings over time in equal bins; critical in red stacked on the rest in black."""
    pts = [(t.timestamp(), f.severity) for f in findings if sev_rank(f.severity) >= 1 and (t := _dt(f.timestamp))]
    if not pts:
        return ""
    t0, t1 = min(p[0] for p in pts), max(p[0] for p in pts)
    if t1 == t0:
        t0, t1 = t0 - 1800, t1 + 1800
    nb = 60
    step = (t1 - t0) / nb
    crit, rest = [0] * nb, [0] * nb
    for t, sv in pts:
        i = min(nb - 1, int((t - t0) / step))
        (crit if sv == "critical" else rest)[i] += 1
    ymax = _nice(max(c + r for c, r in zip(crit, rest)))
    W, H, L, R, T, B = 1000, 240, 44, 6, 10, 30
    bw = (W - L - R) / nb
    y = lambda v: T + (1 - v / ymax) * (H - T - B)
    out = [f"<svg viewBox='0 0 {W} {H}' role='img' aria-label='Findings over time'>"]
    for v in (0, ymax // 2, ymax):
        out.append(f"<text x='{L - 8}' y='{y(v) + 4:.1f}' text-anchor='end'>{v}</text>")
    for i in range(nb):
        x = L + i * bw + 1
        w = max(1.0, bw - 2)
        if rest[i]:
            out.append(f"<rect x='{x:.1f}' y='{y(rest[i]):.1f}' width='{w:.1f}' height='{y(0) - y(rest[i]):.1f}' fill='#000'/>")
        if crit[i]:
            top = rest[i] + crit[i]
            out.append(f"<rect x='{x:.1f}' y='{y(top):.1f}' width='{w:.1f}' height='{y(rest[i]) - y(top):.1f}' fill='#E30613'/>")
    out.append(f"<line x1='{L}' x2='{W - R}' y1='{y(0):.1f}' y2='{y(0):.1f}' stroke='#000'/>")
    span = t1 - t0
    fmt = "%Y-%m-%d %H:%M" if span < 2 * 86400 else "%Y-%m-%d" if span < 400 * 86400 else "%Y-%m"
    for k, anchor in ((0, "start"), (0.5, "middle"), (1, "end")):
        t = datetime.fromtimestamp(t0 + span * k, tz=timezone.utc).strftime(fmt)
        out.append(f"<text x='{L + (W - L - R) * k:.1f}' y='{H - 8}' text-anchor='{anchor}'>{t}</text>")
    out.append("</svg>")
    return "".join(out)


def render(res, groups, matrix, sev_counts, assumptions, max_groups: int = 400) -> str:
    from .rules import RULES
    v, why = res.verdict()
    hosts = list(res.computers)
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    host_label = hosts[0] if len(hosts) == 1 else f"{len(hosts)} hosts"
    n_builtin = len({g["rule_id"] for g in groups if g["source"] == "builtin"})
    n_sigma = len({g["rule_id"] for g in groups if g["source"] == "sigma"})

    H = ["<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>",
         "<meta name='viewport' content='width=device-width,initial-scale=1'>",
         f"<title>Scan report: {_e(host_label)}</title><style>{_font_css()}</style></head><body><div class='w'>"]

    H.append(f"<h1>Scan report: {_e(host_label)}</h1>"
             f"<p>Windows Compromise Scanner {__version__}, {now}</p>")

    verdict = v.capitalize()
    H.append(f"<p class='big{' crit' if v == 'COMPROMISED' else ''}'>{_e(verdict)}</p><p class='lead'>{_e(why)}</p>")

    H.append("<h2 id='summary'>Summary</h2><table class='kv'>")
    comps = ", ".join(hosts[:8]) + (f" and {len(hosts) - 8} more" if len(hosts) > 8 else "")
    for k, val in [("Hosts", _e(comps or "-")),
                   ("Log period", f"{_e(_ts(res.first))} to {_e(_ts(res.last))} UTC"),
                   ("Evidence", f"{len(res.files)} EVTX files, {res.events:,} events, {len(res.channels)} channels"),
                   ("Rules", f"{len(groups)} of {len(RULES) + res.sigma_rules:,} matched "
                             f"({n_builtin} built-in, {n_sigma} Sigma)")]:
        H.append(f"<tr><th>{k}</th><td>{val}</td></tr>")
    notes = res.coverage_notes()
    if notes:
        H.append("<tr><th>Missing logs</th><td>" + "<br>".join(_e(n) for n in notes) + "</td></tr>")
    H.append("</table>")

    top = max(sev_counts[s] for s in SEV_ORDER) or 1
    H.append("<table class='sevt'><thead><tr><th>Severity</th><th class='n'>Findings</th><th></th></tr></thead><tbody>")
    for s in SEV_ORDER[:4]:
        n = sev_counts[s]
        H.append(f"<tr><td style='padding-right:28px'>{_sev(s)}</td><td class='n'>{n:,}</td><td class='bar'>"
                 + (f"<i class='{'c' if s == 'critical' else ''}' style='width:{100 * n / top:.1f}%'></i>" if n else "")
                 + "</td></tr>")
    H.append("</tbody></table>")

    H.append("<h2 id='findings'>Findings</h2><div class='scroll'><table><thead><tr>"
             "<th>Severity</th><th>Rule</th><th class='hide'>Source</th><th class='n'>Hits</th>"
             "<th class='hide'>First seen (UTC)</th></tr></thead><tbody>")
    for g in groups[:max_groups]:
        src = "built-in" if g["source"] == "builtin" else "Sigma"
        H.append(f"<tr><td>{_sev(g['severity'])}</td>"
                 f"<td><a href='#{_anchor(g['rule_id'])}'>{_e(g['title'])}</a></td><td class='hide'>{src}</td>"
                 f"<td class='n'>{g['count']:,}</td><td class='hide m'>{_e(_ts(g['first']))}</td></tr>")
    if not groups:
        H.append("<tr><td colspan='5'>No findings.</td></tr>")
    H.append("</tbody></table></div>")
    if len(groups) > max_groups:
        H.append(f"<p>{len(groups) - max_groups} more rules are in report.json.</p>")

    chart = _chart(res.findings)
    if chart:
        H.append("<h2 id='timeline'>Timeline</h2><div class='scroll chart'>" + chart + "</div>"
                 "<p class='legend'>Red: critical. Black: high, medium, low.</p>")

    if matrix:
        H.append("<h2 id='attack'>ATT&amp;CK techniques</h2><div class='scroll'><table><thead><tr><th>Tactic</th>"
                 "<th>ID</th><th>Technique</th><th class='n'>Findings</th></tr></thead><tbody>")
        for tactic, techs in matrix:
            for j, (t, n) in enumerate(techs.most_common()):
                H.append(f"<tr><td>{_e(tactic) if j == 0 else ''}</td>"
                         f"<td class='m'><a href='https://attack.mitre.org/techniques/{t.replace('.', '/')}/'>{_e(t)}</a></td>"
                         f"<td>{_e(technique_name(t))}</td><td class='n'>{n:,}</td></tr>")
        H.append("</tbody></table></div>")

    # 5 details
    if groups:
        H.append("<h2 id='details'>Details</h2>")
    for g in groups[:max_groups]:
        rid = g["rule_id"]
        H.append(f"<div class='det'><h3 id='{_anchor(rid)}'>{_e(g['title'])}</h3>")
        H.append(f"<p>{_e(g['explanation'])}</p><dl>")
        H.append(f"<dt>Severity</dt><dd>{_sev(g['severity'])}</dd>")
        H.append(f"<dt>Rule</dt><dd><span class='m'>{_e(rid)}</span> "
                 f"({'built-in' if g['source'] == 'builtin' else 'Sigma'})</dd>")
        if g.get("author"):
            H.append(f"<dt>Author</dt><dd>{_e(g['author'])}</dd>")
        if g["techniques"]:
            H.append("<dt>ATT&amp;CK</dt><dd>" + "<br>".join(
                f"<a class='m' href='https://attack.mitre.org/techniques/{t.replace('.', '/')}/'>{_e(t)}</a> "
                f"{_e(technique_name(t))}" for t in g["techniques"]) + "</dd>")
        H.append(f"<dt>Hits</dt><dd>{g['count']:,}</dd>")
        H.append(f"<dt>Seen</dt><dd>{_e(_ts(g['first']))} to {_e(_ts(g['last']))} UTC</dd>")
        H.append(f"<dt>Hosts</dt><dd>{_e(', '.join(g['computers'][:8]) or '-')}</dd>")
        files = [f.replace('\\', '/').rsplit('/', 1)[-1] for f in g["files"]]
        H.append(f"<dt>Log files</dt><dd>{_e(', '.join(files[:4]))}"
                 f"{f' and {len(files) - 4} more' if len(files) > 4 else ''}</dd></dl>")
        for ex in g["examples"]:
            lines = [f"# {_ts(ex.timestamp)} UTC  {ex.computer}  record {ex.record_id}"]
            width = max((len(k) for k in ex.evidence), default=0)
            for k, val in ex.evidence.items():
                sval = val if isinstance(val, str) else json.dumps(val, ensure_ascii=False)
                if len(sval) > 1200:
                    sval = sval[:1200] + " ..."
                lines.append(f"{k.ljust(width)}  {sval}")
            H.append(f"<pre>{_e(chr(10).join(lines))}</pre>")
        if g["count"] > len(g["examples"]):
            H.append(f"<p>{len(g['examples'])} of {g['count']:,} events shown. Full list in report.json.</p>")
        H.append("</div>")

    H.append("<h2 id='limits'>Limitations</h2><ul>" + "".join(f"<li>{_e(x)}</li>" for x in assumptions) + "</ul>")
    if res.errors:
        H.append("<h3>Read errors</h3><pre>" + _e("\n".join(res.errors)) + "</pre>")
    H.append("</div></body></html>")
    return "\n".join(H)
