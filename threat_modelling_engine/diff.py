from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any

from .models import ThreatModel

SEVERITY_ORDER = ("Critical", "High", "Medium", "Low")
SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def _as_dict(data: ThreatModel | dict[str, Any]) -> dict[str, Any]:
    if isinstance(data, ThreatModel):
        return data.model_dump(mode="json")
    return data


def _finding_key(finding: dict[str, Any]) -> tuple[str, str, str]:
    return (
        str(finding.get("component", "")),
        str(finding.get("stride", "")),
        str(finding.get("title", "")),
    )


def _path_key(path: dict[str, Any]) -> tuple[str, ...]:
    steps = path.get("steps") or []
    return tuple(str(s) for s in steps)


def _severity_counts(findings: list[dict[str, Any]]) -> dict[str, int]:
    counts = {sev: 0 for sev in SEVERITY_ORDER}
    for f in findings:
        sev = str(f.get("severity", ""))
        if sev in counts:
            counts[sev] += 1
    return counts


def diff_models(
    base_data: ThreatModel | dict[str, Any],
    head_data: ThreatModel | dict[str, Any],
) -> dict[str, Any]:
    """Compare two threat models and return added/resolved findings, attack paths, and severity deltas."""
    base = _as_dict(base_data)
    head = _as_dict(head_data)

    base_findings: list[dict[str, Any]] = list(base.get("findings") or [])
    head_findings: list[dict[str, Any]] = list(head.get("findings") or [])

    base_counter = Counter(_finding_key(f) for f in base_findings)
    head_counter = Counter(_finding_key(f) for f in head_findings)

    added_findings: list[dict[str, Any]] = []
    remaining_base = Counter(base_counter)
    for f in head_findings:
        key = _finding_key(f)
        if remaining_base[key] > 0:
            remaining_base[key] -= 1
        else:
            added_findings.append(f)

    resolved_findings: list[dict[str, Any]] = []
    remaining_head = Counter(head_counter)
    for f in base_findings:
        key = _finding_key(f)
        if remaining_head[key] > 0:
            remaining_head[key] -= 1
        else:
            resolved_findings.append(f)

    unchanged_count = sum((base_counter & head_counter).values())

    base_paths: list[dict[str, Any]] = list(base.get("attack_paths") or [])
    head_paths: list[dict[str, Any]] = list(head.get("attack_paths") or [])
    base_path_keys = {_path_key(p) for p in base_paths}
    head_path_keys = {_path_key(p) for p in head_paths}

    added_attack_paths = [p for p in head_paths if _path_key(p) not in base_path_keys]
    resolved_attack_paths = [p for p in base_paths if _path_key(p) not in head_path_keys]

    base_counts = _severity_counts(base_findings)
    head_counts = _severity_counts(head_findings)
    severity_delta = {sev: head_counts[sev] - base_counts[sev] for sev in SEVERITY_ORDER}

    return {
        "base_title": base.get("title", "Base"),
        "head_title": head.get("title", "Head"),
        "added_findings": added_findings,
        "resolved_findings": resolved_findings,
        "unchanged_count": unchanged_count,
        "added_attack_paths": added_attack_paths,
        "resolved_attack_paths": resolved_attack_paths,
        "base_counts": base_counts,
        "head_counts": head_counts,
        "severity_delta": severity_delta,
    }


def load_model_json(path: str | Path) -> dict[str, Any]:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def should_fail(diff: dict[str, Any], fail_on: str | None) -> bool:
    """Return True if any added finding meets or exceeds the fail_on severity threshold."""
    if not fail_on:
        return False
    threshold = SEVERITY_RANK.get(fail_on.strip().lower())
    if threshold is None:
        raise ValueError(f"Unsupported --fail-on severity: {fail_on}")
    for finding in diff.get("added_findings") or []:
        sev = str(finding.get("severity", "")).strip().lower()
        if SEVERITY_RANK.get(sev, 0) >= threshold:
            return True
    return False


def render_diff_markdown(diff: dict[str, Any]) -> str:
    """Render a threat-model diff dictionary as a concise PR-ready Markdown summary."""
    lines = [
        "# Threat Model Diff",
        "",
        f"- **Added findings:** {len(diff['added_findings'])}",
        f"- **Resolved findings:** {len(diff['resolved_findings'])}",
        f"- **Unchanged findings:** {diff['unchanged_count']}",
        f"- **Added attack paths:** {len(diff['added_attack_paths'])}",
        "",
        "## Severity Delta",
        "",
        "| Severity | Base | Head | Delta |",
        "|---|---:|---:|---:|",
    ]
    for sev in SEVERITY_ORDER:
        b = diff["base_counts"][sev]
        h = diff["head_counts"][sev]
        d = diff["severity_delta"][sev]
        sign = "+" if d > 0 else ""
        lines.append(f"| {sev} | {b} | {h} | {sign}{d} |")

    if diff["added_findings"]:
        lines += ["", "## Added Findings", ""]
        for f in diff["added_findings"]:
            lines.append(f"- **[{f.get('severity')}] {f.get('title')}** (`{f.get('component')}` — {f.get('stride')})")

    if diff["resolved_findings"]:
        lines += ["", "## Resolved Findings", ""]
        for f in diff["resolved_findings"]:
            lines.append(f"- **[{f.get('severity')}] {f.get('title')}** (`{f.get('component')}` — {f.get('stride')})")

    if diff["added_attack_paths"]:
        lines += ["", "## Added Attack Paths", ""]
        for p in diff["added_attack_paths"]:
            steps = " -> ".join(str(s) for s in (p.get("steps") or []))
            lines.append(f"- **[{p.get('severity')}] {p.get('title')}**: `{steps}`")

    return "\n".join(lines) + "\n"
