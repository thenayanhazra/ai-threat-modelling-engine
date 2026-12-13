import json
from pathlib import Path

from app.cli import main

EXAMPLE = Path(__file__).resolve().parent.parent / "examples" / "payments-platform.yaml"


def test_cli_writes_json_and_pdf(tmp_path: Path) -> None:
    out_json, out_pdf = tmp_path / "m.json", tmp_path / "m.pdf"
    rc = main(["analyze", str(EXAMPLE), "--kind", "kubernetes", "--json", str(out_json), "--pdf", str(out_pdf)])
    assert rc == 0
    model = json.loads(out_json.read_text())
    assert model["findings"] and model["attack_paths"]
    assert out_pdf.read_bytes().startswith(b"%PDF")


def test_cli_ai_enrichment_without_key_falls_back_deterministically(tmp_path: Path, monkeypatch) -> None:
    from app.llm import DEFAULT_OPENAI_MODEL

    assert DEFAULT_OPENAI_MODEL == "gpt-4.1-mini"
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    out_json = tmp_path / "enriched.json"
    rc = main([
        "analyze",
        str(EXAMPLE),
        "--kind",
        "kubernetes",
        "--ai-enrichment",
        "--json",
        str(out_json),
    ])
    assert rc == 0
    model = json.loads(out_json.read_text())
    assert model["ai_enriched"] is False
    assert model["findings"]


def test_cli_creates_missing_parent_directories(tmp_path: Path) -> None:
    out_json = tmp_path / "raw" / "nested" / "threat-model.json"
    out_pdf = tmp_path / "reports" / "nested" / "threat-model.pdf"
    rc = main([
        "analyze",
        str(EXAMPLE),
        "--kind",
        "kubernetes",
        "--json",
        str(out_json),
        "--pdf",
        str(out_pdf),
    ])
    assert rc == 0
    assert out_json.exists()
    assert out_pdf.exists() and out_pdf.read_bytes().startswith(b"%PDF")
