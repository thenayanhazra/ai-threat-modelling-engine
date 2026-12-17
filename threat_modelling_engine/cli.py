"""Command-line interface: analyse a file without running the API server.

    threat-model analyze examples/payments-platform.yaml --kind kubernetes \
        --title "Payments Platform" --json model.json --pdf model.pdf --sarif findings.sarif
"""

from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path

from threat_modelling_engine import __version__
from threat_modelling_engine.engine import analyze
from threat_modelling_engine.llm import DEFAULT_OPENAI_MODEL, enrich
from threat_modelling_engine.models import SourceKind
from threat_modelling_engine.parsers import parse_input
from threat_modelling_engine.report import render_pdf, write_sarif


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="threat-model", description=__doc__.splitlines()[0])
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)
    a = sub.add_parser("analyze", help="build a threat model from a diagram or IaC file")
    a.add_argument("file", type=Path)
    a.add_argument("--kind", choices=[k.value for k in SourceKind], help="input type (default: detect)")
    a.add_argument("--title", default="Infrastructure Threat Model")
    a.add_argument("--json", type=Path, help="write the threat model as JSON")
    a.add_argument("--pdf", type=Path, help="write the executive PDF report")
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
    args = parser.parse_args(argv)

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
    if args.sarif:
        write_sarif(model, args.sarif, input_path=args.file)
    if not args.json and not args.pdf and not args.sarif:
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
