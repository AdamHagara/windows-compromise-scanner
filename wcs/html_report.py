"""Self-contained interactive HTML report: one file, inline CSS and JS, embedded font, no network access.

Layout: verdict hero with a score gauge, severity breakdown, what to check first, ATT&CK tactic overview,
timeline, and a searchable, filterable list of collapsible findings with evidence and advice.
"""
from __future__ import annotations

import base64
import html
import json
import math
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .advice import advice
from .model import sev_rank, technique_name, technique_tactics
from .summary import BAND_HELP, BANDS, SEV_ORDER, summarize

DATA = Path(__file__).parent / "data"
SEV_COLOR = {"critical": "#C8102E", "high": "#E8590C", "medium": "#C99700", "low": "#3D7FB0", "info": "#8A8F98"}
TONE_COLOR = {"bad": "#C8102E", "warn": "#C77700", "ok": "#2F855A"}
DOT = " · "
GAUGE_COLOR = {0: "#2F855A", 30: "#6BA368", 50: "#E0A100", 70: "#E8590C", 90: "#C8102E"}

CSS = r"""
@font-face{font-family:"Source Sans 3";font-weight:200 900;font-style:normal;src:url(data:font/woff2;base64,__FONT__) format("woff2")}
:root{--bg:#F4F5F7;--card:#fff;--ink:#16181D;--ink2:#555B66;--line:#E2E5EA;--soft:#F0F2F5;--accent:#1F4E79;
 --crit:#C8102E;--high:#E8590C;--med:#C99700;--low:#3D7FB0;--info:#8A8F98;--tone:#2F855A;--mono:Consolas,"Cascadia Mono","DejaVu Sans Mono",Menlo,monospace}
@media (prefers-color-scheme:dark){:root{--bg:#121418;--card:#1B1E24;--ink:#E8EAED;--ink2:#A3A9B3;--line:#2C3038;--soft:#23262D;--accent:#8AB4F8}}
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%;scroll-behavior:smooth;scroll-padding-top:64px}
body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.5 "Source Sans 3","Segoe UI",system-ui,Arial,sans-serif}
a{color:var(--accent)}
code,.m{font-family:var(--mono);font-size:13px}
.nav{position:sticky;top:0;z-index:5;background:var(--card);border-bottom:1px solid var(--line)}
.nav .in{max-width:1180px;margin:0 auto;padding:10px 24px;display:flex;gap:22px;align-items:center;overflow-x:auto;white-space:nowrap}
.nav b{font-size:15px;margin-right:auto}.nav a{color:var(--ink2);text-decoration:none;font-size:15px}.nav a:hover{color:var(--ink)}
.w{max-width:1180px;margin:0 auto;padding:24px 24px 64px}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:22px 24px;margin:0 0 20px}
h2{font-size:22px;margin:0 0 4px}h3{font-size:17px;margin:0 0 6px}
.sub{color:var(--ink2);margin:0 0 16px;font-size:15px}
.hero{display:grid;grid-template-columns:300px 1fr;gap:32px;align-items:center;border-top:6px solid var(--tone)}
.gauge svg{width:100%;height:auto;display:block}
.gauge text{font-family:"Source Sans 3","Segoe UI",sans-serif;fill:var(--ink)}
.kicker{text-transform:uppercase;letter-spacing:.08em;font-size:13px;font-weight:700;color:var(--ink2);margin:0}
.verdict{font-size:42px;line-height:1.1;font-weight:800;color:var(--tone);margin:4px 0 10px}
.lead{font-size:18px;margin:0 0 10px;max-width:720px}
.help{font-size:14px;color:var(--ink2);margin:0}
.chips{display:flex;flex-wrap:wrap;gap:6px;margin:12px 0 0}
.chip{display:inline-block;border-radius:999px;padding:2px 10px;font-size:13px;background:var(--soft);border:1px solid var(--line)}
.chip.gun{border-color:var(--crit);color:var(--crit)}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px;margin:0 0 20px}
.stat{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:14px 16px}
.stat .v{font-size:26px;font-weight:700;line-height:1.1;font-variant-numeric:tabular-nums}
.stat .k{font-size:13px;color:var(--ink2);text-transform:uppercase;letter-spacing:.05em}
.stat .d{font-size:13px;color:var(--ink2)}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:20px}
.sevbar{display:flex;height:18px;border-radius:6px;overflow:hidden;gap:2px;background:var(--soft);margin:6px 0 14px}
.sevbar i{display:block;height:100%}
.sevbar.mini{height:10px;margin:5px 0 0;background:transparent;gap:1px}
.sevtiles{display:grid;grid-template-columns:repeat(4,1fr);gap:10px}
.sevtile{border:1px solid var(--line);border-left:5px solid;border-radius:8px;padding:8px 12px;cursor:pointer;background:var(--card);text-align:left;font:inherit;color:inherit}
.sevtile:hover{background:var(--soft)}
.sevtile .v{font-size:24px;font-weight:700;font-variant-numeric:tabular-nums}.sevtile .k{font-size:14px;color:var(--ink2)}
.badge{display:inline-block;min-width:68px;text-align:center;border-radius:5px;padding:1px 8px;font-size:12px;font-weight:700;
 text-transform:uppercase;letter-spacing:.04em;color:#fff}
.b-critical{background:var(--crit)}.b-high{background:var(--high)}.b-medium{background:var(--med);color:#1a1a1a}.b-low{background:var(--low)}.b-info{background:var(--info)}
ol.todo{list-style:none;margin:0;padding:0;counter-reset:t}
ol.todo li{counter-increment:t;display:grid;grid-template-columns:32px 1fr;gap:4px 10px;padding:12px 0;border-top:1px solid var(--line)}
ol.todo li:first-child{border-top:0}
ol.todo li:before{content:counter(t);width:26px;height:26px;border-radius:50%;background:var(--soft);display:grid;place-items:center;font-weight:700;font-size:14px}
ol.todo .t{font-weight:700}ol.todo .t a{color:inherit;text-decoration:none}ol.todo .t a:hover{text-decoration:underline}
ol.todo p{margin:2px 0;font-size:15px}ol.todo .do{color:var(--ink2)}
details.more>summary{cursor:pointer;font-weight:700;padding:10px 0;color:var(--ink2)}details.more>summary:hover{text-decoration:underline}
.tactics{display:grid;grid-template-columns:repeat(auto-fill,minmax(170px,1fr));gap:10px}
.tac{display:flex;flex-direction:column;justify-content:flex-start;border:1px solid var(--line);border-radius:10px;padding:10px 12px 10px 16px;background:var(--card);text-align:left;font:inherit;color:inherit;cursor:pointer;position:relative;overflow:hidden}
.tac:disabled{cursor:default;opacity:.55}
.tac .heat{position:absolute;left:0;top:0;bottom:0;width:5px}
.tac .n{font-size:22px;font-weight:700;font-variant-numeric:tabular-nums}
.tac .name{font-weight:700;font-size:14px}
.tac ul{margin:6px 0 0;padding:0;list-style:none;font-size:13px;color:var(--ink2)}
.tac li{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.tac.on{outline:2px solid var(--accent)}
.chart svg{width:100%;height:auto;display:block}
.chart text{font:12px "Source Sans 3","Segoe UI",sans-serif;fill:var(--ink2)}
.legend{display:flex;gap:16px;flex-wrap:wrap;font-size:14px;margin:8px 0 0;color:var(--ink2)}
.legend i{display:inline-block;width:12px;height:12px;border-radius:3px;margin-right:6px;vertical-align:-1px}
table{border-collapse:collapse;width:100%}
th,td{text-align:left;vertical-align:top;padding:7px 12px 7px 0;border-top:1px solid var(--line);font-size:14px}
th{border-top:0;color:var(--ink2);font-weight:600;font-size:13px;text-transform:uppercase;letter-spacing:.04em}
td.n,th.n{text-align:right;font-variant-numeric:tabular-nums}
.scroll{overflow-x:auto}
.toolbar{display:flex;flex-wrap:wrap;gap:10px;align-items:center;margin:0 0 14px}
.toolbar input[type=search]{flex:1 1 260px;padding:9px 12px;border:1px solid var(--line);border-radius:8px;font:inherit;background:var(--card);color:var(--ink)}
.toolbar select,.btn{padding:8px 12px;border:1px solid var(--line);border-radius:8px;font:inherit;font-size:14px;background:var(--card);color:var(--ink);cursor:pointer}
.btn:hover{background:var(--soft)}
.fchip{border:1px solid var(--line);border-radius:999px;padding:5px 12px;font:inherit;font-size:14px;cursor:pointer;background:var(--card);color:var(--ink)}
.fchip[aria-pressed=false]{opacity:.45;text-decoration:line-through}
.fchip i{display:inline-block;width:10px;height:10px;border-radius:50%;margin-right:6px}
.count{color:var(--ink2);font-size:14px;margin:0 0 10px}
details.f{border:1px solid var(--line);border-radius:10px;margin:0 0 8px;background:var(--card)}
details.f>summary{list-style:none;cursor:pointer;padding:11px 14px;display:grid;grid-template-columns:auto 1fr auto;gap:12px;align-items:center}
details.f>summary::-webkit-details-marker{display:none}
details.f>summary:hover{background:var(--soft);border-radius:10px}
details.f[open]>summary{border-bottom:1px solid var(--line);border-radius:10px 10px 0 0}
.ft{font-weight:600}.fm{font-size:13px;color:var(--ink2)}
.hits{font-variant-numeric:tabular-nums;font-size:14px;color:var(--ink2);white-space:nowrap}
.fb{padding:14px 16px 16px}
.fb p{margin:0 0 10px}
.do{border-left:4px solid var(--accent);background:var(--soft);padding:8px 12px;border-radius:0 8px 8px 0;margin:0 0 12px}
dl.meta{display:grid;grid-template-columns:120px 1fr;gap:3px 12px;margin:0 0 12px;font-size:14px}
dl.meta dt{color:var(--ink2)}dl.meta dd{margin:0;word-break:break-word}
.ev{border:1px solid var(--line);border-radius:8px;margin:0 0 10px;overflow:hidden}
.ev .h{background:var(--soft);padding:5px 10px;font-size:13px;color:var(--ink2)}
.ev table td{font-family:var(--mono);font-size:12.5px;border-top:1px solid var(--line);padding:4px 10px;word-break:break-all;white-space:pre-wrap}
.ev table td.k{width:170px;color:var(--ink2);word-break:normal;white-space:nowrap}
.hidden{display:none!important}
.foot{color:var(--ink2);font-size:14px}
ul.plain{margin:4px 0;padding-left:20px}ul.plain li{margin:4px 0}
@media (max-width:860px){.hero{grid-template-columns:1fr}.gauge{max-width:300px}.grid2{grid-template-columns:1fr}.sevtiles{grid-template-columns:repeat(2,1fr)}
 .verdict{font-size:34px}dl.meta{grid-template-columns:1fr}.hide-s{display:none}}
@media print{body{background:#fff}.nav,.toolbar,.noprint{display:none!important}.card,details.f{break-inside:avoid;border-color:#ccc}
 .w{max-width:none;padding:0}details.f .fb{display:block}}
"""

JS = r"""
(function(){
var q=document.getElementById('q'),src=document.getElementById('src'),cnt=document.getElementById('cnt');
var items=[].slice.call(document.querySelectorAll('details.f'));
var sev={critical:1,high:1,medium:1,low:1,info:1},tac='';
function apply(){
  var t=(q.value||'').toLowerCase().trim(),s=src.value,n=0;
  items.forEach(function(d){
    var ok=sev[d.dataset.sev]&&(!s||d.dataset.src===s)&&(!tac||(' '+d.dataset.tac+' ').indexOf(' '+tac+' ')>=0)
      &&(!t||d.dataset.q.indexOf(t)>=0||d.textContent.toLowerCase().indexOf(t)>=0);
    d.classList.toggle('hidden',!ok); if(ok)n++;
  });
  cnt.textContent='Showing '+n+' of '+items.length+' rules'+(tac?' in tactic '+tac.replace(/_/g,' '):'');
}
document.querySelectorAll('.fchip').forEach(function(b){b.addEventListener('click',function(){
  var on=b.getAttribute('aria-pressed')!=='true';b.setAttribute('aria-pressed',on);sev[b.dataset.sev]=on;apply();});});
document.querySelectorAll('[data-only]').forEach(function(b){b.addEventListener('click',function(){
  var s=b.dataset.only;document.querySelectorAll('.fchip').forEach(function(c){var on=c.dataset.sev===s;
  c.setAttribute('aria-pressed',on);sev[c.dataset.sev]=on;});apply();location.hash='#findings';});});
document.querySelectorAll('.tac[data-tac]').forEach(function(b){b.addEventListener('click',function(){
  tac=(tac===b.dataset.tac)?'':b.dataset.tac;
  document.querySelectorAll('.tac').forEach(function(c){c.classList.toggle('on',c.dataset.tac===tac);});
  apply();if(tac)location.hash='#findings';});});
q.addEventListener('input',apply);src.addEventListener('change',apply);
document.getElementById('reset').addEventListener('click',function(){q.value='';src.value='';tac='';
  document.querySelectorAll('.fchip').forEach(function(c){c.setAttribute('aria-pressed',true);sev[c.dataset.sev]=1;});
  document.querySelectorAll('.tac').forEach(function(c){c.classList.remove('on');});apply();});
document.getElementById('openall').addEventListener('click',function(){items.forEach(function(d){if(!d.classList.contains('hidden'))d.open=true;});});
document.getElementById('closeall').addEventListener('click',function(){items.forEach(function(d){d.open=false;});});
function openTarget(){var h=location.hash.slice(1),d=h&&document.getElementById(h);if(d&&d.tagName==='DETAILS'){d.open=true;}}
window.addEventListener('hashchange',openTarget);openTarget();
window.addEventListener('beforeprint',function(){items.forEach(function(d){d.dataset.was=d.open;d.open=true;});});
window.addEventListener('afterprint',function(){items.forEach(function(d){d.open=d.dataset.was==='true';});});
apply();
})();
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


def _anchor(rid: str) -> str:
    return "r-" + "".join(c if c.isalnum() or c in "-_" else "-" for c in rid)


def _slug(s: str) -> str:
    return "".join(c if c.isalnum() else "_" for c in s)


def _badge(sev: str) -> str:
    return f"<span class='badge b-{_e(sev)}'>{_e(sev)}</span>"


def _attack(t: str) -> str:
    return f"https://attack.mitre.org/techniques/{t.replace('.', '/')}/"


def _font_css() -> str:
    f = DATA / "SourceSans3-latin.woff2"
    if not f.exists():
        return CSS.split("\n", 2)[2]
    return CSS.replace("__FONT__", base64.b64encode(f.read_bytes()).decode())


# ---------------------------------------------------------------------------- charts (server-side SVG)
def _arc(cx, cy, r, a0, a1) -> str:
    """SVG path of a circle arc from angle a0 to a1 (degrees, 180 = left, 0 = right)."""
    x0, y0 = cx + r * math.cos(math.radians(a0)), cy - r * math.sin(math.radians(a0))
    x1, y1 = cx + r * math.cos(math.radians(a1)), cy - r * math.sin(math.radians(a1))
    return f"M{x0:.1f} {y0:.1f} A{r} {r} 0 0 1 {x1:.1f} {y1:.1f}"


def gauge(score: int | None, label: str) -> str:
    """Half-circle gauge with the five score bands and a marker at the score."""
    cx, cy, r, sw = 150, 150, 118, 22
    out = [f"<svg viewBox='0 0 300 190' role='img' aria-label='Suspicion score {score if score is not None else 'n/a'} of 100'>"]
    edges = sorted(lo for lo, *_ in BANDS) + [100]
    for lo, hi in zip(edges, edges[1:]):
        a0, a1 = 180 - 1.8 * lo - (0 if lo == 0 else 0.8), 180 - 1.8 * hi + (0 if hi == 100 else 0.8)
        out.append(f"<path d='{_arc(cx, cy, r, a0, a1)}' stroke='{GAUGE_COLOR[lo]}' stroke-width='{sw}' fill='none'"
                   f" opacity='{1 if score is not None and lo <= score < (hi if hi < 100 else 101) else 0.28}'>"
                   f"<title>{lo}-{hi - 1 if hi < 100 else 100}</title></path>")
    for v in (0, 50, 100):
        a = math.radians(180 - 1.8 * v)
        x, y = cx + (r + sw / 2 + 12) * math.cos(a), cy - (r + sw / 2 + 12) * math.sin(a)
        out.append(f"<text x='{x:.1f}' y='{y + 4:.1f}' text-anchor='middle' font-size='12' opacity='.6'>{v}</text>")
    if score is not None:
        a = math.radians(180 - 1.8 * max(0, min(100, score)))
        x1, y1 = cx + (r - sw / 2 - 6) * math.cos(a), cy - (r - sw / 2 - 6) * math.sin(a)
        x2, y2 = cx + (r + sw / 2 + 4) * math.cos(a), cy - (r + sw / 2 + 4) * math.sin(a)
        out.append(f"<line x1='{x1:.1f}' y1='{y1:.1f}' x2='{x2:.1f}' y2='{y2:.1f}' stroke='currentColor' "
                   f"stroke-width='4' stroke-linecap='round' style='color:var(--ink)'/>")
        out.append(f"<text x='{cx}' y='{cy - 8}' text-anchor='middle' font-size='58' font-weight='800'>{score}</text>")
        out.append(f"<text x='{cx}' y='{cy + 20}' text-anchor='middle' font-size='15' opacity='.7'>of 100</text>")
    else:
        out.append(f"<text x='{cx}' y='{cy - 10}' text-anchor='middle' font-size='22' font-weight='700'>Rules only</text>"
                   f"<text x='{cx}' y='{cy + 14}' text-anchor='middle' font-size='13' opacity='.7'>no model score</text>")
    out.append("</svg>")
    return "".join(out)


def _nice(v: int) -> int:
    for m in (2, 4, 6, 8, 10, 15, 20, 30, 40, 60, 80, 100, 150, 200, 300, 400, 600, 800, 1000, 1500, 2000, 3000,
              5000, 10000, 20000, 50000):
        if m >= v:
            return m
    return v


def timeline(findings, nb: int = 60) -> str:
    """Findings over time in equal bins, stacked by severity (critical on top); hover shows the counts."""
    sevs = ["low", "medium", "high", "critical"]
    pts = [(t.timestamp(), f.severity) for f in findings if f.severity in sevs and (t := _dt(f.timestamp))]
    if not pts:
        return ""
    t0, t1 = min(p[0] for p in pts), max(p[0] for p in pts)
    if t1 == t0:
        t0, t1 = t0 - 1800, t1 + 1800
    step = (t1 - t0) / nb
    bins = [Counter() for _ in range(nb)]
    for t, sv in pts:
        bins[min(nb - 1, int((t - t0) / step))][sv] += 1
    ymax = _nice(max(sum(b.values()) for b in bins))
    W, H, L, R, T, B = 1000, 230, 44, 8, 10, 28
    bw = (W - L - R) / nb
    y = lambda v: T + (1 - v / ymax) * (H - T - B)   # noqa: E731
    span = t1 - t0
    fmt = "%Y-%m-%d %H:%M" if span < 2 * 86400 else "%Y-%m-%d" if span < 400 * 86400 else "%Y-%m"
    out = [f"<svg viewBox='0 0 {W} {H}' role='img' aria-label='Findings over time'>"]
    for v in (0, ymax // 2, ymax):
        out.append(f"<line x1='{L}' x2='{W - R}' y1='{y(v):.1f}' y2='{y(v):.1f}' stroke='var(--line)'/>"
                   f"<text x='{L - 8}' y='{y(v) + 4:.1f}' text-anchor='end'>{v:,}</text>")
    for i, b in enumerate(bins):
        if not b:
            continue
        x, w = L + i * bw + 1, max(1.0, bw - 2)
        a = datetime.fromtimestamp(t0 + i * step, tz=timezone.utc).strftime(fmt)
        tip = f"{a} UTC: " + ", ".join(f"{b[s]} {s}" for s in reversed(sevs) if b[s])
        out.append(f"<g><title>{_e(tip)}</title>")
        base = 0
        for s in sevs:
            if b[s]:
                top = base + b[s]
                h = y(base) - y(top)
                out.append(f"<rect x='{x:.1f}' y='{y(top):.1f}' width='{w:.1f}' height='{max(h - 1, 1):.1f}' "
                           f"fill='{SEV_COLOR[s]}' rx='1.5'/>")
                base = top
        out.append(f"<rect x='{x:.1f}' y='{T}' width='{w:.1f}' height='{H - T - B}' fill='transparent'/></g>")
    for k, anchor in ((0, "start"), (0.5, "middle"), (1, "end")):
        t = datetime.fromtimestamp(t0 + span * k, tz=timezone.utc).strftime(fmt)
        out.append(f"<text x='{L + (W - L - R) * k:.1f}' y='{H - 6}' text-anchor='{anchor}'>{t}</text>")
    out.append("</svg>")
    return "".join(out)


# ---------------------------------------------------------------------------- sections
def _tactics_of(techs) -> list[str]:
    return sorted({ta for t in techs for ta in (technique_tactics(t) or [])})


def _short_tech(t: str) -> str:
    """Sub-technique name without its parent ("LSASS Memory" for T1003.001)."""
    name = technique_name(t) or t
    return name.split(": ", 1)[1] if "." in t and ": " in name else name


def _tactic_grid(matrix) -> str:
    from .report import TACTIC_ORDER
    data = dict(matrix)
    names = [t for t in TACTIC_ORDER if t not in ("Reconnaissance", "Resource Development")]
    names += [t for t in data if t not in names]
    names = [t for t in names if t != "Defense Evasion" or t in data]   # split into Stealth / Defense Impairment
    top = max((sum(c.values()) for c in data.values()), default=1) or 1
    out = ["<div class='tactics'>"]
    for ta in names:
        c = data.get(ta, Counter())
        n = sum(c.values())
        heat = f"rgba(200,16,46,{0.25 + 0.75 * n / top:.2f})" if n else "var(--line)"
        lis = "".join(f"<li title='{_e(t)} {_e(technique_name(t))}'>{_e(_short_tech(t))} "
                      f"<span class='m'>({k})</span></li>" for t, k in c.most_common(3))
        more = f"<li>+{len(c) - 3} more</li>" if len(c) > 3 else ""
        dis = "" if n else " disabled"
        out.append(f"<button class='tac' data-tac='{_slug(ta)}'{dis} title='Show findings of this tactic'>"
                   f"<span class='heat' style='background:{heat}'></span><div class='n'>{n:,}</div>"
                   f"<div class='name'>{_e(ta)}</div><ul>{lis}{more}</ul></button>")
    out.append("</div>")
    return "".join(out)


def _hosts_table(res, n: int = 8) -> str:
    """Events and findings per host, most findings first."""
    per = {}
    for f in res.findings:
        per.setdefault(f.computer or "-", Counter())[f.severity] += 1
    hosts = sorted(set(res.computers) | set(per), key=lambda h: (-sum(per.get(h, {}).values()), -res.computers.get(h, 0)))
    if not hosts:
        return ""
    top = max((sum(per.get(h, Counter()).values()) for h in hosts), default=1) or 1
    rows = []
    for h in hosts[:n]:
        c = per.get(h, Counter())
        bar = "".join(f"<i style='width:{100 * c[x] / top:.1f}%;background:{SEV_COLOR[x]}' title='{c[x]} {x}'></i>"
                      for x in SEV_ORDER[:4] if c[x])
        rows.append(f"<tr><td>{_e(h)}</td><td class='n'>{res.computers.get(h, 0):,}</td>"
                    f"<td class='n'>{sum(c.values()):,}</td><td style='width:38%'><div class='sevbar mini'>{bar}</div></td></tr>")
    more = f"<p class='fm'>{len(hosts) - n} more hosts.</p>" if len(hosts) > n else ""
    return ("<h3 style='margin-top:22px'>Hosts</h3><div class='scroll'><table><thead><tr><th>Host</th><th class='n'>Events</th>"
            f"<th class='n'>Findings</th><th></th></tr></thead><tbody>{''.join(rows)}</tbody></table>{more}</div>")


def _evidence(ex) -> str:
    rows = []
    for k, val in ex.evidence.items():
        sval = val if isinstance(val, str) else json.dumps(val, ensure_ascii=False)
        if len(sval) > 1500:
            sval = sval[:1500] + " …"
        rows.append(f"<tr><td class='k'>{_e(k)}</td><td>{_e(sval)}</td></tr>")
    rec = f", record {_e(ex.record_id)}" if ex.record_id not in (None, "") else ""
    return (f"<div class='ev'><div class='h'>{_e(_ts(ex.timestamp))} UTC · {_e(ex.computer or '-')}{rec}</div>"
            f"<table>{''.join(rows)}</table></div>")


def _finding(g) -> str:
    rid = g["rule_id"]
    tacs = _tactics_of(g["techniques"])
    src = "built-in" if g["source"] == "builtin" else "Sigma"
    q = " ".join([g["title"], rid, src, " ".join(g["techniques"]), " ".join(g["computers"])]).lower()
    hosts = ", ".join(g["computers"][:3]) + (f" +{len(g['computers']) - 3}" if len(g["computers"]) > 3 else "")
    H = [f"<details class='f' id='{_anchor(rid)}' data-sev='{_e(g['severity'])}' data-src='{g['source']}' "
         f"data-tac='{' '.join(_slug(t) for t in tacs)}' data-q='{_e(q)}'>"
         f"<summary>{_badge(g['severity'])}<div><div class='ft'>{_e(g['title'])}</div>"
         f"<div class='fm'>{_e(src)} · {_e(', '.join(tacs) or 'no ATT&CK tactic')} · first {_e(_ts(g['first']))}"
         f"{DOT + _e(hosts) if hosts else ''}</div></div>"
         f"<span class='hits'>{g['count']:,} hit{'s' if g['count'] != 1 else ''}</span></summary><div class='fb'>"]
    H.append(f"<p>{_e(g['explanation'])}</p>")
    H.append(f"<div class='do'><b>What to do.</b> {_e(advice(g['techniques']))}</div><dl class='meta'>")
    H.append(f"<dt>Rule</dt><dd><span class='m'>{_e(rid)}</span> ({src}"
             f"{', by ' + _e(g['author']) if g.get('author') else ''})</dd>")
    if g["techniques"]:
        H.append("<dt>ATT&amp;CK</dt><dd>" + "<br>".join(
            f"<a class='m' href='{_attack(t)}' target='_blank' rel='noopener'>{_e(t)}</a> {_e(technique_name(t))}"
            for t in g["techniques"]) + "</dd>")
    H.append(f"<dt>Seen</dt><dd>{_e(_ts(g['first']))} to {_e(_ts(g['last']))} UTC</dd>")
    comps = g["computers"]
    H.append(f"<dt>Hosts</dt><dd>{_e(', '.join(comps[:10]) or '-')}"
             f"{f' and {len(comps) - 10} more' if len(comps) > 10 else ''}</dd>")
    files = [f.replace("\\", "/").rsplit("/", 1)[-1] for f in g["files"]]
    H.append(f"<dt>Log files</dt><dd>{_e(', '.join(files[:5]))}"
             f"{f' and {len(files) - 5} more' if len(files) > 5 else ''}</dd></dl>")
    for ex in g["examples"]:
        H.append(_evidence(ex))
    if g["count"] > len(g["examples"]):
        H.append(f"<p class='fm'>{len(g['examples'])} of {g['count']:,} events shown.</p>")
    H.append("</div></details>")
    return "".join(H)


def _key_events(findings, n: int = 150) -> str:
    tl = sorted((f for f in findings if sev_rank(f.severity) >= 3), key=lambda x: x.timestamp)
    if not tl:
        return ""
    rows = []
    for f in tl[:n]:
        det = next(iter(f.evidence.values()), "") if f.evidence else ""
        det = det if isinstance(det, str) else json.dumps(det, ensure_ascii=False)
        det = " ".join(det.split())
        det = det if len(det) <= 140 else det[:139] + "…"
        rows.append(f"<tr><td class='m'>{_e(_ts(f.timestamp))}</td><td>{_badge(f.severity)}</td>"
                    f"<td><a href='#{_anchor(f.rule_id)}'>{_e(f.title)}</a></td><td class='hide-s'>{_e(f.computer)}</td>"
                    f"<td class='m hide-s'>{_e(det)}</td></tr>")
    more = f"<p class='fm'>First {n} of {len(tl):,} shown.</p>" if len(tl) > n else ""
    return (f"<details style='margin-top:14px'><summary class='btn' style='display:inline-block'>"
            f"Show {min(n, len(tl)):,} high and critical events in order</summary><div class='scroll' style='margin-top:10px'>"
            f"<table><thead><tr><th>Time (UTC)</th><th>Severity</th><th>Finding</th><th class='hide-s'>Host</th>"
            f"<th class='hide-s'>Detail</th></tr></thead><tbody>{''.join(rows)}</tbody></table>{more}</div></details>")


# ---------------------------------------------------------------------------- page
def render(res, groups, matrix, sev_counts, assumptions, max_groups: int = 400) -> str:
    from .rules import RULES
    s = summarize(res, groups)
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    tone = TONE_COLOR[s["tone"]]

    H = ["<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>",
         "<meta name='viewport' content='width=device-width,initial-scale=1'>",
         f"<title>WCS report: {_e(s['host'])} – {_e(s['label'])}</title>",
         f"<style>{_font_css()}:root{{--tone:{tone}}}</style></head><body>"]
    H.append("<nav class='nav'><div class='in'><b>Windows Compromise Scanner</b><a href='#overview'>Overview</a>"
             "<a href='#todo'>Check first</a><a href='#attack'>ATT&amp;CK</a><a href='#timeline'>Timeline</a>"
             "<a href='#findings'>Findings</a><a href='#about'>About</a></div></nav><main class='w'>")

    # hero
    lead = s["advice"]
    H.append(f"<section class='card hero' id='overview'><div class='gauge'>{gauge(s['score'], s['label'])}</div><div>"
             f"<p class='kicker'>Scan of {_e(s['host'])} · {now}</p>"
             f"<div class='verdict'>{_e(s['label'])}</div><p class='lead'>{_e(lead)}</p>")
    H.append(f"<p class='help'>{_e(BAND_HELP) if s['score'] is not None else 'The machine-learning verdict needs the Sigma rules, which were not loaded; this verdict comes from rule severities only.'}</p>")
    if s["smoking_guns"]:
        H.append("<p class='kicker' style='margin-top:14px'>Direct evidence of attack tools</p><div class='chips'>"
                 + "".join(f"<span class='chip gun'>{_e(x)}</span>" for x in s["smoking_guns"][:12])
                 + (f"<span class='chip'>+{len(s['smoking_guns']) - 12} more</span>" if len(s["smoking_guns"]) > 12 else "")
                 + "</div>")
    H.append("</div></section>")

    # stats
    n_builtin = len({g["rule_id"] for g in groups if g["source"] == "builtin"})
    n_sigma = len({g["rule_id"] for g in groups if g["source"] == "sigma"})
    period = f"{_ts(res.first)[:10]} – {_ts(res.last)[:10]}" if res.first else "-"
    hosts = s["hosts"]
    stats = [("Events checked", f"{res.events:,}", f"{len(res.files)} log files, {len(res.channels)} channels"),
             ("Hosts", f"{len(hosts)}", ", ".join(hosts[:3]) + (" …" if len(hosts) > 3 else "")),
             ("Log period", period, "UTC"),
             ("Rules matched", f"{len(groups):,}", f"of {len(RULES) + res.sigma_rules:,} ({n_builtin} built-in, {n_sigma} Sigma)"),
             ("Findings", f"{len(res.findings):,}", "single rule hits")]
    H.append("<section class='stats'>" + "".join(
        f"<div class='stat'><div class='k'>{_e(k)}</div><div class='v'>{_e(v)}</div><div class='d'>{_e(d)}</div></div>"
        for k, v, d in stats) + "</section>")

    # severity + check first
    total = sum(sev_counts[x] for x in SEV_ORDER[:4]) or 1
    bar = "".join(f"<i style='width:{100 * sev_counts[x] / total:.2f}%;background:{SEV_COLOR[x]}' "
                  f"title='{sev_counts[x]:,} {x}'></i>" for x in SEV_ORDER[:4] if sev_counts[x])
    tiles = "".join(f"<button class='sevtile' data-only='{x}' style='border-left-color:{SEV_COLOR[x]}' "
                    f"title='Show only {x} findings'><div class='v'>{sev_counts[x]:,}</div><div class='k'>{x}</div></button>"
                    for x in SEV_ORDER[:4])
    rules_by = Counter(g["severity"] for g in groups)
    H.append("<div class='grid2'><section class='card'><h2>Severity</h2><p class='sub'>Rule hits by severity. "
             f"{', '.join(f'{rules_by[x]} {x}' for x in SEV_ORDER[:4] if rules_by[x]) or 'No'} rules matched.</p>"
             f"<div class='sevbar'>{bar}</div><div class='sevtiles'>{tiles}</div>")
    H.append(_hosts_table(res))
    if s["coverage_notes"]:
        H.append("<h3 style='margin-top:18px'>Missing logs</h3><ul class='plain'>"
                 + "".join(f"<li>{_e(n)}</li>" for n in s["coverage_notes"]) + "</ul>")
    H.append(f"</section><section class='card' id='todo'><h2>{_e(s['top_title'] if s['calm'] else 'What to check first')}</h2>")
    if s["top"]:
        sub = ("Nothing here points to an attack. These are the most unusual entries, in case you don't recognise "
               "them." if s["calm"] else "The most severe findings, with what was seen and what to do.")
        H.append(f"<p class='sub'>{_e(sub)}</p><ol class='todo'>")
        seen = {}

        def item(i, t):
            same = seen.setdefault(t["advice"], i)
            todo = t["advice"] if same == i else f"Same check as item {same}."
            return (f"<li><div><div class='t'>{_badge(t['severity'])} <a href='#{_anchor(t['rule_id'])}'>{_e(t['title'])}</a>"
                    f" <span class='hits'>· {t['count']:,}×</span></div><p>{_e(t['why'])}</p>"
                    f"<p class='do'>{_e(todo)}</p></div></li>")
        H += [item(i, t) for i, t in enumerate(s["top"], 1)]
        H.append("</ol>")
        if s["more"]:
            k = len(s["top"])
            H.append(f"<details class='more'><summary>Show more ({len(s['more'])})</summary>"
                     f"<ol class='todo' style='counter-reset:t {k}'>"
                     + "".join(item(i, t) for i, t in enumerate(s["more"], k + 1)) + "</ol></details>")
    else:
        H.append("<p class='sub'>No findings of medium or higher severity.</p>")
    H.append("</section></div>")

    # ATT&CK
    H.append("<section class='card' id='attack'><h2>ATT&amp;CK tactics</h2><p class='sub'>Medium and higher findings by "
             "attack stage, in kill-chain order. Click a tactic to filter the findings.</p>")
    H.append(_tactic_grid(matrix) if matrix else "<p>No ATT&amp;CK techniques matched.</p>")
    H.append("</section>")

    # timeline
    chart = timeline(res.findings)
    H.append("<section class='card' id='timeline'><h2>Timeline</h2>")
    if chart:
        H.append("<p class='sub'>Findings over the log period. Hover a bar for counts.</p><div class='scroll chart'>"
                 + chart + "</div><div class='legend'>" + "".join(
                     f"<span><i style='background:{SEV_COLOR[x]}'></i>{x}</span>" for x in SEV_ORDER[:4]) + "</div>")
        H.append(_key_events(res.findings))
    else:
        H.append("<p class='sub'>No findings with a time stamp.</p>")
    H.append("</section>")

    # findings
    H.append(f"<section id='findings'><div class='card'><h2>Findings</h2><p class='sub'>{len(groups):,} rules matched "
             f"{len(res.findings):,} events. Click a rule for the explanation, advice and example events.</p>"
             "<div class='toolbar'><input type='search' id='q' placeholder='Search title, rule, technique, host, evidence…' "
             "aria-label='Search findings'>"
             + "".join(f"<button class='fchip' data-sev='{x}' aria-pressed='true'><i style='background:{SEV_COLOR[x]}'></i>"
                       f"{x}</button>" for x in SEV_ORDER[:4])
             + "<select id='src' aria-label='Rule source'><option value=''>All sources</option><option value='builtin'>"
             "Built-in</option><option value='sigma'>Sigma</option></select>"
             "<button class='btn' id='openall'>Expand all</button><button class='btn' id='closeall'>Collapse all</button>"
             "<button class='btn' id='reset'>Reset</button></div><p class='count' id='cnt'></p>")
    for g in groups[:max_groups]:
        H.append(_finding(g))
    if not groups:
        H.append("<p>No findings.</p>")
    if len(groups) > max_groups:
        H.append(f"<p class='fm'>{len(groups) - max_groups} more rules are in report.json.</p>")
    H.append("</div></section>")

    # about
    H.append("<section class='card' id='about'><h2>About this report</h2><ul class='plain'>"
             + "".join(f"<li>{_e(x)}</li>" for x in assumptions) + "</ul>")
    if res.errors:
        H.append(f"<details><summary>{len(res.errors)} read errors</summary><pre class='m'>"
                 + _e("\n".join(res.errors)) + "</pre></details>")
    H.append(f"<p class='foot'>Windows Compromise Scanner {__version__}. The scan only read event logs; nothing was "
             "changed or sent. Open source: github.com/AdamHagara/windows-compromise-scanner</p></section>")
    H.append(f"</main><script>{JS}</script></body></html>")
    return "\n".join(H)
