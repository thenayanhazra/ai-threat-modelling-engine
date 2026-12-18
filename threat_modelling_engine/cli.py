"""Command-line interface: analyse a file or diff two threat models without running the API server.

    threat-model analyze examples/payments-platform.yaml --kind kubernetes \
        --title "Payments Platform" --json model.json --pdf model.pdf --html model.html --sarif findings.sarif
    threat-model diff base.json head.json --format md --fail-on high
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

from threat_modelling_engine import __version__
from threat_modelling_engine.diff import (
    diff_models,
    load_model_json,
    render_diff_markdown,
    should_fail,
)
from threat_modelling_engine.engine import analyze
from threat_modelling_engine.llm import DEFAULT_OPENAI_MODEL, enrich
from threat_modelling_engine.models import SourceKind
from threat_modelling_engine.parsers import parse_input
from threat_modelling_engine.report import render_pdf, write_html, write_sarif

_KNOWN_SUBCOMMANDS = {"analyze", "diff"}


def _normalize_argv(argv: list[str]) -> list[str]:
    """Allow `threat-model <input> ...` shorthand alongside `threat-model analyze <input> ...`."""
    if not argv:
        return argv
    first = argv[0]
    if first in _KNOWN_SUBCOMMANDS or first in {"-h", "--help", "--version"}:
        return argv
    return ["analyze", *argv]


def main(argv: list[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    normalized_argv = _normalize_argv(raw_argv)

    parser = argparse.ArgumentParser(prog="threat-model", description=__doc__.splitlines()[0])
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    a = sub.add_parser("analyze", help="build a threat model from a diagram or IaC file")
    a.add_argument("file", type=Path)
    a.add_argument("--kind", choices=[k.value for k in SourceKind], help="input type (default: detect)")
    a.add_argument("--title", default="Infrastructure Threat Model")
    a.add_argument("--json", type=Path, help="write the threat model as JSON")
    a.add_argument("--pdf", type=Path, help="write the executive PDF report")
    a.add_argument("--html", type=Path, help="write the executive HTML report")
    a.add_argument("--sarif", type=Path, help="write findings in SARIF 2.1.0 format")
    a.add_argument(
        "--ai-enrichment",
        action="store_true",
        help="enable optional OpenAI executive enrichment (requires OPENAI_API_KEY; falls back to deterministic output)",
    )
    a.add_argument(
        "--model",
        default=None,
        help=f"OpenAI model for --ai-enrichment (default: OPENAI_MODEL or {DEFAULT_OPENAI_MODEL})",
    )

    d = sub.add_parser("diff", help="compare two threat model JSON files for PR gating")
    d.add_argument("base", type=Path, help="baseline threat model JSON")
    d.add_argument("head", type=Path, help="candidate/head threat model JSON")
    d.add_argument(
        "--format",
        choices=["md", "json"],
        default="md",
        help="output format (default: md)",
    )
    d.add_argument("--out", type=Path, help="write diff report to a file instead of stdout")
    d.add_argument(
        "--fail-on",
        choices=["low", "medium", "high", "critical"],
        default=None,
        help="exit non-zero if any newly added finding meets or exceeds this severity",
    )

    args = parser.parse_args(normalized_argv)

    if args.command == "diff":
        base_data = load_model_json(args.base)
        head_data = load_model_json(args.head)
        diff = diff_models(base_data, head_data)
        rendered = (
            json.dumps(diff, indent=2, ensure_ascii=False) + "\n"
            if args.format == "json"
            else render_diff_markdown(diff)
        )
        if args.out:
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_text(rendered, encoding="utf-8")
        else:
            sys.stdout.write(rendered)
        return 1 if should_fail(diff, args.fail_on) else 0

    data = args.file.read_bytes()
    kind = SourceKind(args.kind) if args.kind else None
    model = analyze(parse_input(args.file.name, data, kind), args.title)
    if args.ai_enrichment:
        model = asyncio.run(enrich(model, model_name=args.model))

    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(model.model_dump_json(indent=2))
    if args.pdf:
        args.pdf.parent.mkdir(parents=True, exist_ok=True)
        args.pdf.write_bytes(render_pdf(model))
    if args.html:
        write_html(model, args.html)
    if args.sarif:
        write_sarif(model, args.sarif, input_path=args.file)
    if not args.json and not args.pdf and not args.html and not args.sarif:
        sys.stdout.write(model.model_dump_json(indent=2) + "\n")
    else:
        counts: dict[str, int] = {}
        for f in model.findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        summary = ", ".join(f"{n} {s}" for s, n in sorted(counts.items()))
        print(f"{len(model.findings)} findings ({summary}); {len(model.attack_paths)} attack paths")
    return 0


if __name__ == "__main__":
    sys.exit(main())
