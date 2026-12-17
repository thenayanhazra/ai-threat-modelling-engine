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
        story += [Paragraph(safe(f"{f.id} · {f.severity} · {f.stride} · confidence {f.confidence}"), styles["Heading3"]), Paragraph(f"<b>{safe(f.title)}</b> — {safe(f.description)}", styles["BodyText"]), Paragraph(safe("Evidence: " + "; ".join(f.evidence)), styles["Small"]), Paragraph(safe("MITRE ATT&CK: " + "; ".join(f.mitre_attack)), styles["Small"]), Spacer(1, 5)]
    if model.attack_paths:
        story += [PageBreak(), Paragraph("Attack paths", styles["Heading1"])]
        for p in model.attack_paths: story += [Paragraph(safe(f"{p.id} · {p.title}"), styles["Heading3"]), Paragraph(safe(" → ".join(p.steps)), styles["BodyText"]), Paragraph(safe(p.rationale), styles["Small"])]
    story += [PageBreak(), Paragraph("Coverage and assumptions", styles["Heading1"]), Paragraph(safe(str(model.architecture.coverage)), styles["BodyText"])]
    story += [Paragraph("Assumptions", styles["Heading2"])] + [Paragraph("• " + safe(x), styles["BodyText"]) for x in model.architecture.assumptions]
    story += [Paragraph("Parser warnings", styles["Heading2"])] + [Paragraph("• " + safe(x), styles["BodyText"]) for x in model.architecture.warnings]
    story += [Spacer(1, 12), Paragraph(model.methodology, styles["Small"]), Paragraph(model.disclaimer, styles["Small"])]
    doc.build(story); return out.getvalue()
