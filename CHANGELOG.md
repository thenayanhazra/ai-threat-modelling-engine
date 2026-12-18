# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.0] - 2026-12-18

### Added
- Dedicated **AI & Agentic Security Threat Rules** mapped to **MITRE ATLAS** (`AML.T0051`, `AML.T0054`, `AML.T0048`, `AML.T0024`) and **OWASP LLM/Agentic** for LLM/agent, vector DB/RAG, MCP server, and guardrail nodes.
- Expanded Kubernetes security parser covering `initContainers`, pod-level `securityContext`, `hostPID`/`hostIPC`, `hostPath` volumes, and dangerous `capabilities.add`.
- PR-gate **`threat-model diff`** command (`threat_modelling_engine/diff.py`) comparing baseline and head JSON models with `--format md|json` and `--fail-on <severity>`.
- Programmatic HTML executive report generator (`render_html` / `write_html` / `--html <path>`).

## [0.2.0] - 2026-12-17

### Changed
- **PyPI-safe package rename**: Renamed Python package from `app` to `threat_modelling_engine` to avoid top-level `site-packages/app` collisions when installed alongside other packages. Updated CLI entry point (`threat-model`), `Dockerfile` (`uvicorn threat_modelling_engine.main:app`), tests, and documentation accordingly.

### Added
- **Native SARIF 2.1.0 output**: Added `to_sarif()` and `write_sarif()` in `threat_modelling_engine/report.py` with full `locations` (`physicalLocation.artifactLocation.uri` and `region.startLine`) and `logicalLocations` coverage, wired to `threat-model analyze --sarif <path>`.
- **Release distribution automation**: Added opt-in PyPI trusted publishing (`publish-pypi`, gated on `vars.ENABLE_PYPI_PUBLISH == 'true'`) and GitHub Container Registry publishing (`publish-ghcr` -> `ghcr.io/thenayanhazra/ai-threat-modelling-engine`) to `.github/workflows/release.yml`.

## [0.1.0] - 2026-11-30

### Added
- Initial release of AI Threat Modelling Engine with safe parsers for Mermaid, draw.io XML, Terraform HCL2, Kubernetes multi-document YAML, and Docker Compose.
- Deterministic STRIDE ruleset (`2026.07`) with evidence tagging, confidence levels, graph-based attack paths, and Enterprise ATT&CK v18 mappings.
- FastAPI service (`/health`, `/v1/analyze`, `/v1/report.pdf`), CLI (`threat-model analyze`), executive PDF generation, and optional OpenAI executive enrichment with deterministic fallback.
- Hosted live sample executive report via GitHub Pages.
