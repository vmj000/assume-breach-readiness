"""Render findings as one self-contained HTML report (no external assets, light and dark themes)."""
import datetime
from html import escape
from typing import Any, Dict, List, Optional

from ..checks.base import DOMAINS, Finding
from .fonts import typography
from .theme import eyebrow, theme_css
from ..scoring import LEVELS, SEV_ORDER, remediation_plan, score

LEVEL_STATUS = {0: "critical", 1: "serious", 2: "warning", 3: "good", None: "none"}
SEV_STATUS = {"critical": "critical", "high": "serious", "medium": "warning", "low": "muted", "info": "muted"}
SEV_ICON = {"critical": "&#9670;", "high": "&#9650;", "medium": "&#9679;", "low": "&#9675;", "info": "&#9675;"}
STATUS_LABEL = {"PASS": "Pass", "FAIL": "Fail", "UNKNOWN": "Unknown", "MANUAL": "Interview", "N/A": "N/A"}

CSS = """
:root{
  --bg:#f7f7f5;--surface:#ffffff;--surface-2:#f0f0ed;--border:#e2e2dd;
  --text:#191919;--text-2:#5c5c58;--text-3:#85857f;--accent:#1f5fae;
  --good:#0aac23;--warning:#fbb315;--serious:#f18a59;--critical:#dc3c3d;--muted:#a3a39d;--track:#e6e6e1;
  --banner-bg:#fff6dc;--banner-border:#f0d98a;
}
@media (prefers-color-scheme: dark){
  :root:not([data-theme="light"]){
    color-scheme:dark;--bg:#121212;--surface:#191919;--surface-2:#222221;--border:#2f2f2d;
    --text:#efefef;--text-2:#b3b3ad;--text-3:#8a8a84;--accent:#6aa5ec;--muted:#6f6f6a;--track:#2c2c2a;
    --banner-bg:#2b2411;--banner-border:#5a4a1a;
  }
}
:root[data-theme="dark"]{
  color-scheme:dark;--bg:#121212;--surface:#191919;--surface-2:#222221;--border:#2f2f2d;
  --text:#efefef;--text-2:#b3b3ad;--text-3:#8a8a84;--accent:#6aa5ec;--muted:#6f6f6a;--track:#2c2c2a;
  --banner-bg:#2b2411;--banner-border:#5a4a1a;
}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);
  font:15px/1.55 var(--font-body)}
.wrap{max-width:1080px;margin:0 auto;padding:32px 16px 64px}
h1{font-family:var(--font-display);font-weight:600;font-size:30px;line-height:1.2;margin:0 0 6px;letter-spacing:-.01em}
h2{font-family:var(--font-display);font-weight:600;font-size:21px;margin:44px 0 6px}
h2+p.lead{margin-top:0}
p.lead,.sub{color:var(--text-2)}
.sub{font-size:14px}
code{font:13px var(--font-mono);background:var(--surface-2);padding:1px 5px;border-radius:4px}
.banner{background:var(--banner-bg);border:1px solid var(--banner-border);border-radius:8px;padding:10px 14px;
  font-size:14px;margin-bottom:24px}
.card{background:var(--surface);border:1px solid var(--border);border-radius:10px;padding:20px}
.hero{display:grid;grid-template-columns:minmax(220px,1fr) 2fr;gap:16px;margin-top:20px}
.hero .big{font-family:var(--font-display);font-size:46px;font-weight:600;line-height:1}
.hero .lvl{display:flex;align-items:center;gap:10px;margin-top:8px;font-weight:600}
.stats{display:grid;grid-template-columns:repeat(4,1fr);gap:12px}
.stat .n{font-size:28px;font-weight:650;line-height:1.1}
.stat .k{font-size:13px;color:var(--text-2)}
.dot{display:inline-block;width:10px;height:10px;border-radius:50%;flex:none}
.s-critical{--c:var(--critical)} .s-serious{--c:var(--serious)} .s-warning{--c:var(--warning)}
.s-good{--c:var(--good)} .s-muted{--c:var(--muted)} .s-none{--c:var(--track)}
.dot,.seg.on{background:var(--c)}
table{width:100%;border-collapse:collapse;font-size:14px}
th{text-align:left;font-weight:600;color:var(--text-2);font-size:12px;text-transform:uppercase;letter-spacing:.04em;
  padding:8px 10px;border-bottom:1px solid var(--border)}
td{padding:10px;border-bottom:1px solid var(--border);vertical-align:middle}
tr:last-child td{border-bottom:0}
td.num{text-align:right;font-variant-numeric:tabular-nums}
.meter{display:flex;gap:2px;width:132px;flex:none}
.seg{height:10px;flex:1;background:var(--track)}
.seg:first-child{border-radius:4px 0 0 4px}.seg:last-child{border-radius:0 4px 4px 0}
.lvlcell{display:flex;align-items:center;gap:12px;min-width:250px}
.lvlcell .t{font-size:13px;white-space:nowrap}
.scroll{overflow-x:auto}
.redflags{list-style:none;padding:0;margin:0;display:grid;gap:8px}
.redflags li{display:flex;gap:10px;align-items:flex-start;background:var(--surface);border:1px solid var(--border);
  border-left:4px solid var(--critical);border-radius:8px;padding:10px 14px}
.redflags .scope{color:var(--text-3);font-size:13px}
.plan{display:grid;grid-template-columns:repeat(3,1fr);gap:16px}
.plan h3{margin:0 0 2px;font-size:16px}
.plan .when{font-size:13px;color:var(--text-2);margin-bottom:12px}
.plan ol{margin:0;padding-left:20px;display:grid;gap:10px;font-size:14px}
.plan .meta{display:block;color:var(--text-3);font-size:12px}
.chips{display:flex;flex-wrap:wrap;gap:8px;margin:12px 0 16px}
.chip{border:1px solid var(--border);background:var(--surface);color:var(--text);border-radius:999px;padding:5px 12px;
  font-size:13px;cursor:pointer;display:inline-flex;gap:6px;align-items:center}
.chip[aria-pressed="true"]{border-color:var(--accent);box-shadow:inset 0 0 0 1px var(--accent)}
.chip .c{color:var(--text-3)}
details.f{background:var(--surface);border:1px solid var(--border);border-radius:8px;margin-bottom:8px}
details.f>summary{list-style:none;cursor:pointer;padding:12px 14px;display:grid;
  grid-template-columns:104px 44px 1fr;gap:10px;align-items:baseline}
details.f>summary::-webkit-details-marker{display:none}
details.f[open]>summary{border-bottom:1px solid var(--border)}
.badge{display:inline-flex;align-items:center;gap:6px;font-size:12px;font-weight:600;text-transform:uppercase;
  letter-spacing:.03em;white-space:nowrap}
.badge .ic{color:var(--c);font-size:11px}
.cid{font:12px var(--font-mono);color:var(--text-3)}
.ttl{font-weight:600}
.ttl .scope{display:block;font-weight:400;color:var(--text-2);font-size:13px}
.body{padding:12px 14px 16px 168px;font-size:14px}
.body h4{margin:12px 0 4px;font-size:12px;text-transform:uppercase;letter-spacing:.04em;color:var(--text-2)}
.body h4:first-child{margin-top:0}
.body ul{margin:0;padding-left:18px}
.body li{word-break:break-word}
.legend{display:flex;flex-wrap:wrap;gap:16px;font-size:13px;color:var(--text-2);margin-top:12px}
.legend span{display:inline-flex;align-items:center;gap:6px}
.method{display:grid;grid-template-columns:1fr 1fr;gap:16px;font-size:14px}
.method dl{margin:0}.method dt{font-weight:600;margin-top:8px}.method dd{margin:0;color:var(--text-2)}
footer{margin-top:48px;font-size:13px;color:var(--text-3)}
@media (max-width:760px){
  .hero,.plan,.method{grid-template-columns:1fr}
  .stats{grid-template-columns:repeat(2,1fr)}
  details.f>summary{grid-template-columns:1fr;gap:4px}
  .lvlcell{min-width:0;flex-direction:column;align-items:flex-start;gap:4px}
  .meter{width:96px}
  td,th{padding:8px 6px}
  .hide-sm{display:none}
  .body{padding-left:14px}
}
"""

JS = """
(function(){
  var chips=document.querySelectorAll('.chip');
  function apply(v){
    document.querySelectorAll('details.f').forEach(function(d){
      d.hidden = !(v==='all' || d.dataset.sev===v || d.dataset.status===v);
    });
    chips.forEach(function(c){c.setAttribute('aria-pressed', c.dataset.v===v?'true':'false');});
  }
  chips.forEach(function(c){c.addEventListener('click',function(){apply(c.dataset.v);});});
  apply('FAIL');
})();
"""


def _e(x: Any) -> str:
    return escape("" if x is None else str(x))


def _meter(level, label: str) -> str:
    st = LEVEL_STATUS.get(level, "none")
    filled = -1 if level is None else level
    segs = "".join(f'<span class="seg{" on" if i <= filled else ""}"></span>' for i in range(4))
    lvl_txt = "Not assessed" if level is None else f"Level {level} &middot; {_e(label)}"
    return (f'<div class="lvlcell s-{st}"><div class="meter" role="img" aria-label="{_e(lvl_txt)}">{segs}</div>'
            f'<span class="t">{lvl_txt}</span></div>')


def _badge(f: Finding) -> str:
    if f.status == "FAIL":
        st = SEV_STATUS[f.severity]
        return f'<span class="badge s-{st}"><span class="ic">{SEV_ICON[f.severity]}</span>{_e(f.severity)}</span>'
    st = {"PASS": "good", "UNKNOWN": "muted", "MANUAL": "muted"}.get(f.status, "muted")
    ic = {"PASS": "&#10003;", "UNKNOWN": "?", "MANUAL": "&#9998;"}.get(f.status, "&ndash;")
    return f'<span class="badge s-{st}"><span class="ic">{ic}</span>{_e(STATUS_LABEL[f.status])}</span>'


def _finding(f: Finding) -> str:
    ev = "".join(f"<li>{_e(e)}</li>" for e in f.evidence)
    red = ' <span class="badge s-critical"><span class="ic">&#9873;</span>red flag</span>' if f.auto_critical else ""
    body = (f"<h4>Finding</h4><p style='margin:0'>{_e(f.summary)}</p>"
            + (f"<h4>Evidence</h4><ul>{ev}</ul>" if ev else "")
            + f"<h4>Why it matters</h4><p style='margin:0'>{_e(f.why)}</p>"
            + f"<h4>Fix</h4><p style='margin:0'>{_e(f.fix)}</p>")
    sev = f.severity if f.status == "FAIL" else ""
    return (f'<details class="f" data-status="{_e(f.status)}" data-sev="{_e(sev)}"><summary>{_badge(f)}'
            f'<span class="cid">{_e(f.check_id)}</span>'
            f'<span class="ttl">{_e(f.title)}{red}<span class="scope">{_e(f.scope)} &middot; {_e(f.summary)}</span>'
            f'</span></summary><div class="body">{body}</div></details>')


def render(findings: List[Finding], meta: Dict[str, Any], title: str = "Assume-Breach Readiness Report",
           org_name: str = "", projects: List[str] = None, sample_note: str = "",
           brand: str = "default", web_fonts: bool = True, font_dir: Optional[str] = None) -> str:
    font_head, font_css, _embedded = typography(brand, web_fonts, font_dir)
    sc = score(findings)
    plan = remediation_plan(findings)
    ov = sc["overall"]
    fs = ov["failsBySeverity"]
    collected = (meta.get("collectedAt") or "")[:10]

    rows = []
    for d, info in sc["domains"].items():
        c = info["counts"]
        tip = (f"{info['name']}: {c['PASS']} pass, {c['FAIL']} fail, {c['UNKNOWN']} unknown, "
               f"{c['MANUAL']} interview; {info['redFlags']} red flag(s)")
        wp = "&ndash;" if info["weightedPass"] is None else f"{info['weightedPass']}%"
        rows.append(
            f'<tr title="{_e(tip)}"><td><strong>{d}.</strong> {_e(info["name"])}</td>'
            f'<td>{_meter(info["level"], info["label"])}</td>'
            f'<td class="num hide-sm">{wp}</td><td class="num">{c["FAIL"]}</td>'
            f'<td class="num">{info["redFlags"] or "&ndash;"}</td>'
            f'<td class="num hide-sm">{c["UNKNOWN"] or "&ndash;"}</td><td class="num hide-sm">{info["coverage"]}%</td></tr>')

    reds = [f for f in findings if f.auto_critical]
    red_html = "".join(
        f'<li><span class="badge s-critical"><span class="ic">&#9873;</span></span><div>'
        f'<strong>{_e(f.title)}</strong><br>{_e(f.summary)}<div class="scope">{_e(f.scope)} &middot; '
        f'{_e(f.check_id)}</div></div></li>' for f in reds) or "<li>No red flags.</li>"

    def plan_col(key: str, head: str, when: str) -> str:
        items = "".join(
            f'<li><strong>{_e(i["title"])}</strong>'
            f'<span class="meta">{_e(i["checkId"])} &middot; {_e(i["severity"])}'
            f'{" &middot; red flag" if i["redFlag"] else ""} &middot; {len(i["scopes"])} scope(s)</span>'
            f'{_e(i["fix"])}</li>' for i in plan[key]) or "<li>Nothing in this window.</li>"
        return f'<div class="card"><h3>{head}</h3><div class="when">{when}</div><ol>{items}</ol></div>'

    order = {"FAIL": 0, "UNKNOWN": 1, "MANUAL": 2, "PASS": 3, "N/A": 4}
    ordered = sorted(findings, key=lambda f: (order[f.status],
                                             SEV_ORDER.index(f.severity) if f.severity else 9,
                                             not f.auto_critical, f.domain, f.check_id))
    counts = {k: sum(1 for f in findings if f.status == k) for k in order}
    chips = [("FAIL", "All failures", counts["FAIL"])] + \
            [(s, s.capitalize(), fs[s]) for s in ("critical", "high", "medium", "low") if fs[s]] + \
            [("UNKNOWN", "Unknown", counts["UNKNOWN"]), ("MANUAL", "Interview", counts["MANUAL"]),
             ("PASS", "Passed", counts["PASS"]), ("all", "Everything", len(findings))]
    chip_html = "".join(f'<button class="chip" type="button" data-v="{v}">{_e(lbl)}<span class="c">{n}</span></button>'
                        for v, lbl, n in chips)

    manual = [f for f in findings if f.status == "MANUAL"]
    manual_html = "".join(f"<li><strong>{_e(f.title)}</strong> ({_e(f.check_id)}): "
                          f"{_e(f.evidence[0] if f.evidence else f.summary)}</li>" for f in manual)

    lvl_legend = "".join(f'<span><span class="dot s-{LEVEL_STATUS[l]}"></span>Level {l} &middot; {_e(n)}</span>'
                         for l, n in LEVELS.items())
    banner = f'<div class="banner">{sample_note}</div>' if sample_note else ""
    proj = ", ".join(projects or [])
    ov_status = LEVEL_STATUS.get(ov["level"])
    cov = meta.get("coverage", {})

    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{_e(title)}</title>
<meta name="description" content="Atlas assume-breach readiness: domain maturity, red flags and a 30/60/90-day plan.">
{font_head}<style>{font_css}
{CSS}
{theme_css(brand)}</style></head>
<body><div class="wrap">
{banner}
{eyebrow(brand)}<h1>{_e(title)}</h1>
<div class="sub">{_e(org_name)}{" &middot; " + _e(proj) if proj else ""} &middot; collected {_e(collected)}
 &middot; scope: {_e(meta.get("scope"))} &middot; {len({f.check_id for f in findings})} checks, {len(findings)} results</div>

<section class="hero">
  <div class="card">
    <div class="sub">Overall readiness</div>
    <div class="big">Level {_e(ov["level"])}</div>
    <div class="lvl s-{ov_status}"><span class="dot"></span>{_e(ov["label"])}</div>
    <p class="sub" style="margin:12px 0 0">Capped at Level 1 while any red flag is open.</p>
  </div>
  <div class="card stats">
    <div class="stat"><div class="n">{ov["redFlags"]}</div><div class="k">Red flags</div></div>
    <div class="stat"><div class="n">{ov["fails"]}</div><div class="k">Failed controls</div></div>
    <div class="stat"><div class="n">{fs["critical"]} / {fs["high"]}</div><div class="k">Critical / high</div></div>
    <div class="stat"><div class="n">{counts["UNKNOWN"]}</div><div class="k">Not visible (unknown)</div></div>
  </div>
</section>

<h2>Domain scorecard</h2>
<p class="lead">Maturity per domain. Weighted pass rate excludes unknown and interview items; coverage shows how much
of the domain the scanner could see.</p>
<div class="card scroll"><table>
<thead><tr><th>Domain</th><th>Maturity</th><th class="num hide-sm">Weighted pass</th><th class="num">Fails</th>
<th class="num">Red flags</th><th class="num hide-sm">Unknown</th><th class="num hide-sm">Coverage</th></tr></thead>
<tbody>{"".join(rows)}</tbody></table>
<div class="legend">{lvl_legend}</div></div>

<h2>Red flags</h2>
<p class="lead">Any one of these means a single compromised credential or agent can cause serious harm.</p>
<ul class="redflags">{red_html}</ul>

<h2>30 / 60 / 90-day plan</h2>
<p class="lead">Failures grouped by control. Red flags and critical items first.</p>
<div class="plan">
{plan_col("30", "First 30 days", "Red flags and critical")}
{plan_col("60", "Days 31&ndash;60", "High severity")}
{plan_col("90", "Days 61&ndash;90", "Medium and low")}
</div>

<h2>All findings</h2>
<div class="chips" role="toolbar" aria-label="Filter findings">{chip_html}</div>
<div id="findings">{"".join(_finding(f) for f in ordered)}</div>

<h2>Interview checklist</h2>
<p class="lead">Controls the Admin API cannot see. Confirm these with the customer's security, platform and AI teams.</p>
<div class="card"><ul style="margin:0;padding-left:18px;display:grid;gap:8px">{manual_html}</ul></div>

<h2>Method</h2>
<div class="card method">
  <dl>
    <dt>Level 0 &middot; Exposed</dt><dd>A red flag failed, or under 40% of weighted controls pass.</dd>
    <dt>Level 1 &middot; Basic</dt><dd>A critical control failed, or under 70% pass.</dd>
    <dt>Level 2 &middot; Hardened</dt><dd>70% or more pass with no critical failure.</dd>
    <dt>Level 3 &middot; Assume-breach ready</dt><dd>90% or more pass with no critical or high failure.</dd>
  </dl>
  <dl>
    <dt>Read-only</dt><dd>Atlas Admin API v2, GET requests only; configuration, never customer data.</dd>
    <dt>Weights</dt><dd>Critical 10, high 5, medium 3, low 1.</dd>
    <dt>Unknown is never a pass</dt><dd>Resources the credential could not read lower coverage instead of
      raising the score{f" ({len(cov.get('denied', []))} resource(s) were not visible)" if cov else ""}.</dd>
    <dt>Personal data</dt><dd>{"Emails and names redacted at collection." if meta.get("piiRedacted") else
      "Not redacted."}</dd>
  </dl>
</div>

<footer>Generated by assume-breach-readiness {_e(meta.get("toolVersion", ""))} on
{datetime.date.today().isoformat()}.</footer>
</div>
<script>{JS}</script>
</body></html>
"""
