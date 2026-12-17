import json
from pathlib import Path

from threat_modelling_engine import __version__
from threat_modelling_engine.cli import main
from threat_modelling_engine.engine import analyze
from threat_modelling_engine.models import SourceKind
from threat_modelling_engine.parsers import parse_input
from threat_modelling_engine.report import SARIF_SCHEMA, to_sarif, write_sarif

EXAMPLE = Path(__file__).resolve().parent.parent / "examples" / "payments-platform.yaml"


def test_cli_writes_json_and_pdf(tmp_path: Path) -> None:
    out_json, out_pdf = tmp_path / "m.json", tmp_path / "m.pdf"
    rc = main(["analyze", str(EXAMPLE), "--kind", "kubernetes", "--json", str(out_json), "--pdf", str(out_pdf)])
    assert rc == 0
    model = json.loads(out_json.read_text())
    assert model["findings"] and model["attack_paths"]
    assert out_pdf.read_bytes().startswith(b"%PDF")


def test_cli_ai_enrichment_without_key_falls_back_deterministically(tmp_path: Path, monkeypatch) -> None:
    from threat_modelling_engine.llm import DEFAULT_OPENAI_MODEL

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
    out_sarif = tmp_path / "sarif" / "nested" / "findings.sarif"
    rc = main([
        "analyze",
        str(EXAMPLE),
        "--kind",
        "kubernetes",
        "--json",
        str(out_json),
        "--pdf",
        str(out_pdf),
        "--sarif",
        str(out_sarif),
    ])
    assert rc == 0
    assert out_json.exists()
    assert out_pdf.exists() and out_pdf.read_bytes().startswith(b"%PDF")
    assert out_sarif.exists()


def test_sarif_output_structure_and_locations(tmp_path: Path) -> None:
    out_sarif = tmp_path / "nested" / "findings.sarif"
    rc = main([
        "analyze",
        str(EXAMPLE),
        "--kind",
        "kubernetes",
        "--sarif",
        str(out_sarif),
    ])
    assert rc == 0
    sarif = json.loads(out_sarif.read_text())
    assert sarif["$schema"] == SARIF_SCHEMA
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"]) == 1

    run = sarif["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "ai-threat-modelling-engine"
    assert driver["version"] == __version__ == "0.2.0"

    rule_ids = {r["id"] for r in driver["rules"]}
    results = run["results"]
    assert len(results) > 0
    assert len(results) == len(rule_ids)

    for res in results:
        assert res["ruleId"] in rule_ids
        assert res["level"] in {"error", "warning", "note"}
        assert res["message"]["text"]
        assert "locations" in res and len(res["locations"]) >= 1
        for loc in res["locations"]:
            phys = loc["physicalLocation"]
            assert phys["artifactLocation"]["uri"]
            assert phys["region"]["startLine"] >= 1


def test_to_sarif_without_input_path_populates_fallback_uri(tmp_path: Path) -> None:
    arch = parse_input(EXAMPLE.name, EXAMPLE.read_bytes(), SourceKind.kubernetes)
    model = analyze(arch, "Payments Platform")
    sarif = to_sarif(model)
    results = sarif["runs"][0]["results"]
    assert len(results) == len(model.findings)
    for res in results:
        phys = res["locations"][0]["physicalLocation"]
        assert phys["artifactLocation"]["uri"].startswith("architecture/")
        assert phys["region"]["startLine"] >= 1

    written = write_sarif(model, tmp_path / "out" / "model.sarif")
    assert written.exists()
    assert json.loads(written.read_text())["version"] == "2.1.0"
