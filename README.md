# AI Threat Modelling Engine

[![CI](https://github.com/thenayanhazra/ai-threat-modelling-engine/actions/workflows/ci.yml/badge.svg)](https://github.com/thenayanhazra/ai-threat-modelling-engine/actions/workflows/ci.yml)
[![Live Sample Report](https://img.shields.io/badge/Sample_Report-Live_Demo-172554)](https://thenayanhazra.github.io/ai-threat-modelling-engine/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**Turns an architecture diagram or infrastructure code into a threat model that a board can read and an engineer can act on.**

> **Live sample report:** [View the hosted executive report](https://thenayanhazra.github.io/ai-threat-modelling-engine/) ([PDF](https://thenayanhazra.github.io/ai-threat-modelling-engine/sample-report.pdf) · [JSON](https://thenayanhazra.github.io/ai-threat-modelling-engine/sample-report.json)) — 11 findings and 4 attack paths generated from the sample payments platform without cloning.

Give it a Mermaid or draw.io diagram, Terraform, Kubernetes manifests or a Docker Compose file. It returns STRIDE findings tied to evidence in your own files, attack paths from the internet to your sensitive assets, MITRE ATT&CK mappings, and an executive PDF.

## Why it matters

- **Threat modelling usually lags delivery.** Workshops take weeks while the architecture changes daily. This produces a first-pass model in seconds, so expert time goes on judgment rather than inventory.
- **Every finding shows its evidence.** Each threat points to the resource and setting that triggered it, with a confidence level. The report also states what it could not see, so nothing is claimed without a source.
- **One analysis, two audiences.** The PDF opens with severity counts and priority actions for leadership. The JSON API feeds the same findings into engineering backlogs.

## What you get

A scan of [a sample payments platform](examples/payments-platform.yaml) with two deliberate weaknesses: a public admin console running as root, and payment secrets reachable from the internet.

<img src="docs/img/sample-report.png" alt="Executive threat report showing severity counts, priority actions, a critical privilege finding and four attack paths" width="720">

[Live sample report (HTML)](https://thenayanhazra.github.io/ai-threat-modelling-engine/) · [Full sample report (PDF)](docs/sample-report/sample-report.pdf) · [JSON](docs/sample-report/sample-report.json): 11 findings and 4 attack paths, generated in under a second.

> **Part of a kit.** This tool is one of four that [AI Security Assessment](https://github.com/thenayanhazra/ai-security-assessment) runs together against an AI agent platform, combining their findings into one executive report.

---

## What works

- Mermaid flowcharts and draw.io XML diagrams
- Terraform resource discovery and risky-setting detection
- Kubernetes multi-document YAML (including `initContainers`, pod-level `securityContext`, `hostPID`/`hostIPC`, `hostPath` volumes, and dangerous Linux capabilities) and Docker Compose
- Dedicated AI & agentic component detection (LLM/agent/orchestrator, vector DB/RAG, MCP server/tool gateway, prompt guardrails) with deterministic **MITRE ATLAS** (`AML.T0051`, `AML.T0054`, `AML.T0048`, `AML.T0024`) and **OWASP LLM/Agentic** rules
- Deterministic findings tied to supplied evidence
- Graph-based paths from public entry points to data stores, privileged workloads, or high-impact AI assets
- JSON API, native SARIF 2.1.0, self-contained HTML executive report (`--html`), and board-ready PDF output
- PR-gate `diff` mode comparing baseline vs head threat models with severity deltas and `--fail-on` thresholds
- Optional OpenAI executive enrichment (`gpt-4.1-mini` by default) constrained to deterministic evidence and existing finding IDs
- Parser coverage, unsupported-construct warnings, assumptions, and confidence per finding
- Kubernetes Ingress/Service/workload, Secret, and persistent-volume relationship resolution
- Bounded uploads and graph traversal, structured error handling, and AI failure fallback

The engine does not claim that a MITRE technique occurred. Mappings describe plausible adversary behavior and must be validated against runtime evidence.

## Run

Pull the published container image from GitHub Container Registry:

```bash
docker pull ghcr.io/thenayanhazra/ai-threat-modelling-engine:latest
docker run -p 8000:8000 ghcr.io/thenayanhazra/ai-threat-modelling-engine:latest
```

Or build locally with Docker Compose:

```bash
cp .env.example .env
docker compose up --build
```

Open `http://localhost:8000/docs`, or:

```bash
curl -F file=@examples/architecture.mmd \
  -F kind=mermaid \
  -F title="Payments Platform" \
  -F ai_enrichment=true \
  http://localhost:8000/v1/analyze

curl -o threat-model.pdf \
  -F file=@examples/architecture.mmd \
  -F kind=mermaid \
  http://localhost:8000/v1/report.pdf
```

For `.yaml`/`.yml`, pass `kind=kubernetes` or `kind=compose` because the extension is ambiguous.

### From the command line

```bash
pip install git+https://github.com/thenayanhazra/ai-threat-modelling-engine
threat-model analyze examples/payments-platform.yaml --kind kubernetes \
  --title "Payments Platform" --json model.json --pdf model.pdf --html model.html --sarif findings.sarif
```

The `--html` flag writes a self-contained, HTML-escaped executive report suitable for sharing or publishing to CI artifacts, and `--sarif` writes a SARIF 2.1.0 report with per-finding `locations` for GitHub Code Scanning.

Compare two threat models in pull-request CI gates with `threat-model diff`:

```bash
threat-model diff base-model.json head-model.json --format md --out diff.md --fail-on high
```

`diff` calculates newly added findings, resolved findings, unchanged counts, newly introduced attack paths, and per-severity deltas, exiting non-zero when any newly added finding meets or exceeds `--fail-on` (`low|medium|high|critical`).

The CLI runs deterministically with no API key by default. To enable optional OpenAI executive enrichment, set `OPENAI_API_KEY` and pass `--ai-enrichment` (defaults to `OPENAI_MODEL=gpt-4.1-mini`, overridable with `--model`):

```bash
export OPENAI_API_KEY=sk-...
threat-model analyze examples/payments-platform.yaml --kind kubernetes \
  --title "Payments Platform" --ai-enrichment --model gpt-4.1-mini --pdf model.pdf
```

### Configuration

| Variable | Default | Purpose |
|---|---|---|
| `OPENAI_API_KEY` | *(unset)* | Optional API key for executive enrichment; deterministic output is used when unset |
| `OPENAI_MODEL` | `gpt-4.1-mini` | OpenAI model used when AI enrichment is enabled |
| `ENABLE_LLM` | `true` | Set to `false` to disable AI enrichment globally |
| `MAX_UPLOAD_BYTES` | `5242880` | Maximum API upload size in bytes (5 MiB) |

## Development

```bash
python -m venv .venv
. .venv/bin/activate
pip install -e '.[dev]'
pytest
ruff check .
uvicorn threat_modelling_engine.main:app --reload
```

## Architecture

```mermaid
flowchart TD
  input[Diagram or IaC] --> parser[Safe format parser]
  parser --> graph[Normalized component graph]
  graph --> engine[STRIDE and path engine]
  engine --> model[Evidence-backed threat model]
  model --> json[JSON API]
  model --> pdf[Executive PDF]
  model --> sarif[SARIF 2.1.0]
```

## API and safety boundaries

Uploads are parsed in memory and capped at 5 MiB. XML uses `defusedxml`; YAML uses `safe_load_all`. The service does not execute Terraform, templates, containers, or uploaded code. Deploy behind authentication, TLS, malware scanning, tenant isolation, rate limits, and encrypted storage if inputs or reports are retained.

Terraform uses an HCL AST, but effective values from variables, provider defaults, modules, plans, and state remain evidence gaps. Kubernetes runtime reachability, cloud IAM, service meshes, and NetworkPolicy also require additional evidence. Reports label findings as candidates and expose coverage, assumptions, warnings, and confidence so absence of a finding is never presented as proof of safety.

## Roadmap

- OpenAI JSON-schema structured outputs and richer evidence-grounded narrative sections
- Terraform plan/state and module ingestion
- Kubernetes RBAC, NetworkPolicy, service-mesh, and cloud-IAM resolution
- Editable assumptions, compensating controls, risk acceptance, and reviewer workflow
- DFD visualization, multi-tenant persistence, SSO/RBAC, audit logs, and signed reports
- ATT&CK Enterprise version pinning and automated mapping validation

## License

MIT — see [LICENSE](LICENSE).
