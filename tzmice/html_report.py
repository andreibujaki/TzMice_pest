"""Visual HTML investigator report for managers and analysts."""

from __future__ import annotations

import html
from pathlib import Path
from typing import Optional


def _gauge(score: int) -> str:
    score = max(0, min(100, int(score)))
    color = "#c62828" if score >= 85 else "#ef6c00" if score >= 60 else "#f9a825" if score >= 35 else "#546e7a"
    return f"""
    <div class="gauge">
      <div class="gauge-bar"><div class="gauge-fill" style="width:{score}%;background:{color}"></div></div>
      <div class="gauge-label" style="color:{color}">{score}/100</div>
    </div>"""


def _why(report: dict) -> str:
    parts = report.get("evidence_breakdown") or []
    if not parts:
        return "<p class='muted'>No scored evidence classes.</p>"
    lis = "".join(
        f"<li><strong>+{html.escape(str(p.get('weight')))}</strong> {html.escape(str(p.get('signal')))}</li>"
        for p in parts
    )
    return f"<ul class='why'>{lis}</ul>"


def render(report: dict, title: Optional[str] = None) -> str:
    score = int(report.get("confidence_score") or 0)
    assessment = html.escape(str(report.get("assessment") or ""))
    platform = html.escape(str(report.get("platform") or ""))
    mode = html.escape(str(report.get("mode") or ""))
    overall = html.escape(str(report.get("overall_severity") or ""))
    ioc_age = report.get("ioc_pack_age_days")
    ioc_warn = report.get("ioc_pack_stale")

    findings_rows = []
    for f in report.get("findings", []):
        findings_rows.append(
            "<tr>"
            f"<td>{html.escape(str(f.get('severity')))}</td>"
            f"<td>{html.escape(str(f.get('mitre') or ''))}</td>"
            f"<td>{html.escape(str(f.get('tactic') or ''))}</td>"
            f"<td>{html.escape(str(f.get('title') or ''))}</td>"
            f"<td>{html.escape(str(f.get('evidence') or '')[:120])}</td>"
            "</tr>"
        )

    timeline_rows = []
    for ev in report.get("timeline") or []:
        timeline_rows.append(
            f"<li><time>{html.escape(str(ev.get('time') or '?'))}</time> "
            f"{html.escape(str(ev.get('title') or ''))}</li>"
        )

    fleet = report.get("fleet_top") or report.get("fleet_ranking") or []
    fleet_html = ""
    if fleet:
        items = "".join(
            f"<li><span class='dev'>{html.escape(str(r.get('device_id')))}</span> "
            f"<span class='sc'>{html.escape(str(r.get('score')))}</span></li>"
            for r in fleet[:10]
            if int(r.get("score") or 0) > 0
        )
        fleet_html = f"<section><h2>Top riskiest devices</h2><ol class='fleet'>{items}</ol></section>"

    stale = ""
    if ioc_warn:
        stale = f"<p class='warn'>IOC pack age: {ioc_age} days (exceeds freshness threshold).</p>"
    elif ioc_age is not None:
        stale = f"<p class='muted'>IOC pack age: {ioc_age} days.</p>"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<title>{html.escape(title or 'TzMice_pest investigator report')}</title>
<style>
:root {{ font-family: "Segoe UI", system-ui, sans-serif; color: #1a1a1a; }}
body {{ margin: 0; background: #f4f6f8; }}
main {{ max-width: 960px; margin: 2rem auto; background: #fff; padding: 2rem; border-radius: 12px;
  box-shadow: 0 8px 30px rgba(0,0,0,.08); }}
h1 {{ margin-top: 0; font-size: 1.6rem; }}
h2 {{ font-size: 1.15rem; border-bottom: 1px solid #e0e0e0; padding-bottom: .35rem; }}
.muted {{ color: #607d8b; }}
.warn {{ color: #b71c1c; font-weight: 600; }}
.gauge {{ display: flex; align-items: center; gap: 1rem; margin: 1rem 0 1.5rem; }}
.gauge-bar {{ flex: 1; height: 14px; background: #eceff1; border-radius: 999px; overflow: hidden; }}
.gauge-fill {{ height: 100%; }}
.gauge-label {{ font-size: 1.4rem; font-weight: 700; min-width: 4.5rem; }}
.meta {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr)); gap: .75rem; margin-bottom: 1.5rem; }}
.meta div {{ background: #fafafa; border: 1px solid #eee; border-radius: 8px; padding: .75rem; }}
.meta b {{ display: block; font-size: .75rem; color: #78909c; text-transform: uppercase; }}
table {{ width: 100%; border-collapse: collapse; font-size: .92rem; }}
th, td {{ text-align: left; padding: .5rem .4rem; border-bottom: 1px solid #eee; vertical-align: top; }}
th {{ color: #546e7a; font-size: .75rem; text-transform: uppercase; }}
.why {{ line-height: 1.6; }}
.timeline {{ list-style: none; padding: 0; }}
.timeline li {{ padding: .4rem 0; border-left: 3px solid #90caf9; padding-left: .75rem; margin-bottom: .35rem; }}
.timeline time {{ display: block; color: #607d8b; font-size: .8rem; }}
.fleet {{ padding-left: 1.2rem; }}
.fleet .sc {{ font-weight: 700; margin-left: .5rem; }}
footer {{ margin-top: 2rem; font-size: .8rem; color: #90a4ae; }}
</style>
</head>
<body>
<main>
  <h1>{html.escape(title or 'TzMice_pest investigator report')}</h1>
  <p class="muted">Read-only TZRat confidence hunter · platform={platform} · mode={mode}</p>
  {_gauge(score)}
  <p><strong>Assessment:</strong> {assessment}</p>
  {stale}
  <div class="meta">
    <div><b>Overall severity</b>{overall}</div>
    <div><b>Findings</b>{html.escape(str(report.get('finding_count') or 0))}</div>
    <div><b>Max severity</b>{html.escape(str(report.get('max_severity') or ''))}</div>
    <div><b>Kit</b>{html.escape(str(report.get('kit') or 'TzMice_pest'))} {html.escape(str(report.get('version') or ''))}</div>
  </div>

  <section>
    <h2>Why this score</h2>
    {_why(report)}
  </section>

  {fleet_html}

  <section>
    <h2>ATT&CK-tagged findings</h2>
    <table>
      <thead><tr><th>Sev</th><th>MITRE</th><th>Tactic</th><th>Title</th><th>Evidence</th></tr></thead>
      <tbody>
        {''.join(findings_rows) or '<tr><td colspan="5">None</td></tr>'}
      </tbody>
    </table>
  </section>

  <section>
    <h2>Timeline</h2>
    <ul class="timeline">
      {''.join(timeline_rows) or '<li class="muted">No timeline events</li>'}
    </ul>
  </section>

  <footer>Authorized defensive use only. Complements AV/EDR/Play Protect. Not a malware PoC.</footer>
</main>
</body>
</html>
"""


def write_html(path: str, report: dict, title: Optional[str] = None) -> None:
    Path(path).write_text(render(report, title=title), encoding="utf-8")
    print(f"Wrote HTML report → {path}")
