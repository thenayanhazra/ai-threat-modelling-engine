from __future__ import annotations

import json
import re
from html import escape
from io import BytesIO
from pathlib import Path
from typing import Any

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from . import __version__
from .models import ThreatModel

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_SEVERITY_TO_SARIF_LEVEL = {
    "Critical": "error",
    "High": "error",
    "Medium": "warning",
    "Low": "note",
}


def _slug(value: str) -> str:
    return re.sub(r"[^a-zA-Z0-9_.-]+", "-", value.strip()).strip("-").lower() or "architecture"


def to_sarif(model: ThreatModel, input_path: str | Path | None = None) -> dict[str, Any]:
    """Convert a ThreatModel into a SARIF 2.1.0 compliant dictionary."""
    base_uri = Path(input_path).as_posix() if input_path is not None else None
    rules: list[dict[str, Any]] = []
    seen_rules: set[str] = set()
    results: list[dict[str, Any]] = []

    for f in model.findings:
        rule_id = f.id
        level = _SEVERITY_TO_SARIF_LEVEL.get(f.severity, "warning")
        artifact_uri = base_uri or f"architecture/{_slug(f.component)}"

        if rule_id not in seen_rules:
            seen_rules.add(rule_id)
            rules.append(
                {
                    "id": rule_id,
                    "name": f.title,
                    "shortDescription": {"text": f"{f.stride}: {f.title}"},
                    "fullDescription": {"text": f.description},
                    "defaultConfiguration": {"level": level},
                    "properties": {
                        "stride": f.stride,
                        "severity": f.severity,
                        "mitre_attack": list(f.mitre_attack),
                        "mitre_atlas": list(f.mitre_atlas),
                        "owasp_llm": list(f.owasp_llm),
                    },
                }
            )

        msg = f"[{f.stride}] {f.title} ({f.component}): {f.description}"
        if f.evidence:
            msg = f"{msg} Evidence: {'; '.join(f.evidence)}"

        results.append(
            {
                "ruleId": rule_id,
                "level": level,
                "message": {"text": msg},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": artifact_uri},
                            "region": {"startLine": 1},
                        },
                        "logicalLocations": [
                            {
                                "name": f.component,
                                "fullyQualifiedName": f.component,
                                "kind": "component",
                            }
                        ],
                    }
                ],
                "properties": {
                    "stride": f.stride,
                    "severity": f.severity,
                    "likelihood": f.likelihood,
                    "component": f.component,
                    "confidence": f.confidence,
                    "status": f.status,
                    "evidence": list(f.evidence),
                    "mitre_attack": list(f.mitre_attack),
                    "mitre_atlas": list(f.mitre_atlas),
                    "owasp_llm": list(f.owasp_llm),
                    "recommendations": list(f.recommendations),
                },
            }
        )

    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "ai-threat-modelling-engine",
                        "version": __version__,
                        "informationUri": "https://github.com/thenayanhazra/ai-threat-modelling-engine",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }


def write_sarif(
    model: ThreatModel,
    path: str | Path,
    input_path: str | Path | None = None,
) -> Path:
    """Write a SARIF 2.1.0 report to disk, creating parent directories if needed."""
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(
        json.dumps(to_sarif(model, input_path=input_path), indent=2, ensure_ascii=False) + "\n"
    )
    return out


def render_html(model: ThreatModel) -> str:
    """Render a clean, self-contained, HTML-escaped executive threat model report."""
    safe = lambda value: escape(str(value), quote=True)
    counts = {s: sum(f.severity == s for f in model.findings) for s in ("Critical", "High", "Medium", "Low")}

    finding_cards: list[str] = []
    for f in model.findings:
        sev_cls = f.severity.lower()
        evidence_items = "".join(f"<li>{safe(ev)}</li>" for ev in f.evidence)
        rec_items = "".join(f"<li>{safe(rec)}</li>" for rec in f.recommendations)
        tags: list[str] = []
        tags.extend(f'<span class="tag tag-attack">{safe(t)}</span>' for t in f.mitre_attack)
        tags.extend(f'<span class="tag tag-atlas">{safe(t)}</span>' for t in f.mitre_atlas)
        tags.extend(f'<span class="tag tag-owasp">{safe(t)}</span>' for t in f.owasp_llm)
        tags_html = "".join(tags)
        finding_cards.append(
            f'<article class="finding-card">'
            f'<div class="finding-header">'
            f'<span class="badge badge-{safe(sev_cls)}">{safe(f.severity)}</span>'
            f'<span class="finding-id">{safe(f.id)}</span>'
            f'<span class="finding-meta">{safe(f.stride)} · {safe(f.component)} · confidence: {safe(f.confidence)}</span>'
            f'</div>'
            f'<h3>{safe(f.title)}</h3>'
            f'<p>{safe(f.description)}</p>'
            f'<div class="tags">{tags_html}</div>'
            f'<div class="detail-grid">'
            f'<div><h4>Evidence</h4><ul>{evidence_items}</ul></div>'
            f'<div><h4>Recommendations</h4><ul>{rec_items}</ul></div>'
            f'</div>'
            f'</article>'
        )

    findings_section = "".join(finding_cards) if finding_cards else "<p class=\"muted\">No candidate findings generated.</p>"

    path_items = "".join(
        f'<li><span class="badge badge-{safe(p.severity.lower())}">{safe(p.severity)}</span> '
        f'<strong>{safe(p.id)} · {safe(p.title)}</strong>: '
        f'<code>{safe(" -> ".join(p.steps))}</code><br>'
        f'<span class="muted">{safe(p.rationale)}</span></li>'
        for p in model.attack_paths
    )
    paths_section = f'<ul class="path-list">{path_items}</ul>' if path_items else "<p class=\"muted\">No attack paths identified.</p>"

    priority_items = "".join(f"<li>{safe(r)}</li>" for r in model.recommendations[:10])
    assumptions_items = "".join(f"<li>{safe(a)}</li>" for a in model.architecture.assumptions)
    warnings_items = "".join(f"<li>{safe(w)}</li>" for w in model.architecture.warnings)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{safe(model.title)} — Threat Model Report</title>
<style>
  :root {{ --navy: #172554; --slate: #334155; --muted: #64748b; --bg: #f8fafc; --card: #ffffff; --border: #e2e8f0; }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: var(--bg); color: #0f172a; line-height: 1.5; }}
  header {{ background: var(--navy); color: #fff; padding: 2rem 1.5rem; }}
  .container {{ max-width: 1040px; margin: 0 auto; padding: 1.5rem; }}
  header h1 {{ margin: 0 0 0.5rem; font-size: 1.75rem; }}
  header p {{ margin: 0; color: #cbd5e1; max-width: 78ch; }}
  .kpi-grid {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 1rem; margin: 1.5rem 0; }}
  .kpi {{ background: var(--card); border: 1px solid var(--border); border-radius: 8px; padding: 1rem; text-align: center; }}
  .kpi .num {{ font-size: 1.75rem; font-weight: 700; display: block; }}
  .kpi.critical .num {{ color: #b91c1c; }}
  .kpi.high .num {{ color: #c2410c; }}
  .kpi.medium .num {{ color: #a16207; }}
  .kpi.low .num {{ color: #1d4ed8; }}
  section {{ background: var(--card); border: 1px solid var(--border); border-radius: 8px; padding: 1.25rem 1.5rem; margin-bottom: 1.25rem; }}
  h2 {{ margin-top: 0; color: var(--navy); font-size: 1.2rem; border-bottom: 1px solid var(--border); padding-bottom: 0.4rem; }}
  .finding-card {{ border: 1px solid var(--border); border-radius: 6px; padding: 1rem; margin-bottom: 0.9rem; }}
  .finding-header {{ display: flex; flex-wrap: wrap; gap: 0.5rem; align-items: center; margin-bottom: 0.4rem; }}
  .finding-id {{ font-family: monospace; font-weight: 600; color: var(--navy); }}
  .finding-meta {{ font-size: 0.85rem; color: var(--muted); }}
  .finding-card h3 {{ margin: 0.2rem 0 0.4rem; font-size: 1.05rem; }}
  .badge {{ display: inline-block; padding: 0.15rem 0.55rem; border-radius: 999px; font-size: 0.75rem; font-weight: 700; text-transform: uppercase; }}
  .badge-critical {{ background: #fee2e2; color: #991b1b; }}
  .badge-high {{ background: #ffedd5; color: #9a3412; }}
  .badge-medium {{ background: #fef9c3; color: #854d0e; }}
  .badge-low {{ background: #dbeafe; color: #1e40af; }}
  .tags {{ display: flex; flex-wrap: wrap; gap: 0.35rem; margin: 0.6rem 0; }}
  .tag {{ font-size: 0.75rem; padding: 0.15rem 0.5rem; border-radius: 4px; }}
  .tag-attack {{ background: #e2e8f0; color: #1e293b; }}
  .tag-atlas {{ background: #ede9fe; color: #5b21b6; }}
  .tag-owasp {{ background: #dcfce7; color: #166534; }}
  .detail-grid {{ display: grid; grid-template-columns: 1fr 1fr; gap: 1rem; }}
  .detail-grid h4 {{ margin: 0.4rem 0 0.25rem; font-size: 0.85rem; color: var(--slate); }}
  .detail-grid ul {{ margin: 0; padding-left: 1.2rem; font-size: 0.88rem; }}
  .path-list {{ padding-left: 1.2rem; }}
  .path-list li {{ margin-bottom: 0.65rem; }}
  .muted {{ color: var(--muted); font-size: 0.9rem; }}
  footer {{ font-size: 0.82rem; color: var(--muted); padding: 0.75rem 0 2rem; }}
  @media (max-width: 720px) {{ .kpi-grid, .detail-grid {{ grid-template-columns: 1fr 1fr; }} }}
</style>
</head>
<body>
<header>
  <div class="container">
    <h1>{safe(model.title)}</h1>
    <p>{safe(model.summary)}</p>
  </div>
</header>
<main class="container">
  <div class="kpi-grid">
    <div class="kpi critical"><span class="num">{counts['Critical']}</span>Critical</div>
    <div class="kpi high"><span class="num">{counts['High']}</span>High</div>
    <div class="kpi medium"><span class="num">{counts['Medium']}</span>Medium</div>
    <div class="kpi low"><span class="num">{counts['Low']}</span>Low</div>
  </div>
  <section>
    <h2>Priority Actions</h2>
    <ul>{priority_items or '<li class="muted">No recommendations generated.</li>'}</ul>
  </section>
  <section>
    <h2>Findings ({len(model.findings)})</h2>
    {findings_section}
  </section>
  <section>
    <h2>Attack Paths ({len(model.attack_paths)})</h2>
    {paths_section}
  </section>
  <section>
    <h2>Coverage, Assumptions &amp; Warnings</h2>
    <p class="muted"><strong>Parser Coverage:</strong> <code>{safe(model.architecture.coverage)}</code></p>
    <h3>Assumptions</h3>
    <ul>{assumptions_items or '<li class="muted">None recorded.</li>'}</ul>
    <h3>Parser Warnings</h3>
    <ul>{warnings_items or '<li class="muted">None recorded.</li>'}</ul>
  </section>
  <footer>
    <p><strong>Methodology:</strong> {safe(model.methodology)}</p>
    <p><strong>Disclaimer:</strong> {safe(model.disclaimer)}</p>
  </footer>
</main>
</body>
</html>
"""


def write_html(model: ThreatModel, path: str | Path) -> Path:
    """Write a self-contained HTML executive report to disk."""
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(render_html(model), encoding="utf-8")
    return out


def render_pdf(model: ThreatModel) -> bytes:
    out = BytesIO(); styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="Small", parent=styles["BodyText"], fontSize=8, leading=10))
    doc = SimpleDocTemplate(out, pagesize=A4, rightMargin=16*mm, leftMargin=16*mm, topMargin=16*mm, bottomMargin=16*mm, title=model.title)
    safe = lambda value: escape(str(value))
    story = [Paragraph(safe(model.title), styles["Title"]), Paragraph("Executive threat assessment", styles["Heading2"]), Paragraph(safe(model.summary), styles["BodyText"]), Spacer(1, 8)]
    counts = {s: sum(f.severity == s for f in model.findings) for s in ("Critical", "High", "Medium", "Low")}
    table = Table([["Critical", "High", "Medium", "Low"], [counts[x] for x in ("Critical", "High", "Medium", "Low")]], colWidths=[40*mm]*4)
    table.setStyle(TableStyle([("BACKGROUND", (0,0), (-1,0), colors.HexColor("#172554")), ("TEXTCOLOR", (0,0), (-1,0), colors.white), ("ALIGN", (0,0), (-1,-1), "CENTER"), ("GRID", (0,0), (-1,-1), .5, colors.grey), ("FONTNAME", (0,0), (-1,0), "Helvetica-Bold")]))
    story += [table, Spacer(1, 10), Paragraph("Priority actions", styles["Heading2"])]
    story += [Paragraph(f"• {safe(r)}", styles["BodyText"]) for r in model.recommendations[:8]]
    story += [PageBreak(), Paragraph("STRIDE findings", styles["Heading1"])]
    for f in model.findings:
        story += [Paragraph(safe(f"{f.id} · {f.severity} · {f.stride} · confidence {f.confidence}"), styles["Heading3"]), Paragraph(f"<b>{safe(f.title)}</b> — {safe(f.description)}", styles["BodyText"]), Paragraph(safe("Evidence: " + "; ".join(f.evidence)), styles["Small"]), Paragraph(safe("MITRE ATT&CK: " + "; ".join(f.mitre_attack)), styles["Small"])]
        if f.mitre_atlas:
            story.append(Paragraph(safe("MITRE ATLAS: " + "; ".join(f.mitre_atlas)), styles["Small"]))
        if f.owasp_llm:
            story.append(Paragraph(safe("OWASP LLM/Agentic: " + "; ".join(f.owasp_llm)), styles["Small"]))
        story.append(Spacer(1, 5))
    if model.attack_paths:
        story += [PageBreak(), Paragraph("Attack paths", styles["Heading1"])]
        for p in model.attack_paths: story += [Paragraph(safe(f"{p.id} · {p.title}"), styles["Heading3"]), Paragraph(safe(" → ".join(p.steps)), styles["BodyText"]), Paragraph(safe(p.rationale), styles["Small"])]
    story += [PageBreak(), Paragraph("Coverage and assumptions", styles["Heading1"]), Paragraph(safe(str(model.architecture.coverage)), styles["BodyText"])]
    story += [Paragraph("Assumptions", styles["Heading2"])] + [Paragraph("• " + safe(x), styles["BodyText"]) for x in model.architecture.assumptions]
    story += [Paragraph("Parser warnings", styles["Heading2"])] + [Paragraph("• " + safe(x), styles["BodyText"]) for x in model.architecture.warnings]
    story += [Spacer(1, 12), Paragraph(model.methodology, styles["Small"]), Paragraph(model.disclaimer, styles["Small"])]
    doc.build(story); return out.getvalue()
