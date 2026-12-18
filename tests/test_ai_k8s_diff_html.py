from __future__ import annotations

import json
from pathlib import Path

from threat_modelling_engine.cli import main
from threat_modelling_engine.diff import diff_models, render_diff_markdown, should_fail
from threat_modelling_engine.engine import analyze
from threat_modelling_engine.models import SourceKind
from threat_modelling_engine.parsers import parse_input
from threat_modelling_engine.report import render_html, to_sarif, write_html

MERMAID_EXAMPLE = Path(__file__).resolve().parent.parent / "examples" / "architecture.mmd"


def test_ai_agentic_mermaid_rules_map_mitre_atlas_and_owasp() -> None:
    diagram = b"""flowchart LR
    user[Internet User] --> guard[Prompt Guardrail]
    guard --> agent[LLM Agent Orchestrator]
    agent --> rag[Vector DB RAG Store]
    agent --> mcp[MCP Tool Gateway]
    """
    arch = parse_input("ai-platform.mmd", diagram, SourceKind.mermaid)
    roles = {c.name: c.ai_role for c in arch.components}
    assert roles["Prompt Guardrail"] == "guardrail"
    assert roles["LLM Agent Orchestrator"] == "llm"
    assert roles["Vector DB RAG Store"] == "vector_db"
    assert roles["MCP Tool Gateway"] == "mcp_server"

    model = analyze(arch, "Agentic AI Platform")
    atlas_ids = {tag.split()[0] for f in model.findings for tag in f.mitre_atlas}
    owasp_tags = [tag for f in model.findings for tag in f.owasp_llm]

    assert "AML.T0051" in atlas_ids
    assert "AML.T0054" in atlas_ids
    assert "AML.T0048" in atlas_ids
    assert "AML.T0024" in atlas_ids
    assert any("LLM01" in t for t in owasp_tags)
    assert any("ASI02" in t for t in owasp_tags)
    assert any(p.steps[-1] == "MCP Tool Gateway" for p in model.attack_paths)
    assert "MITRE ATLAS" in model.methodology

    sarif = to_sarif(model, "ai-platform.mmd")
    assert any(r["properties"]["mitre_atlas"] for r in sarif["runs"][0]["results"])


def test_non_ai_architecture_emits_no_atlas_findings() -> None:
    arch = parse_input(MERMAID_EXAMPLE.name, MERMAID_EXAMPLE.read_bytes(), SourceKind.mermaid)
    model = analyze(arch)
    assert all(not f.mitre_atlas for f in model.findings)
    assert all(not f.owasp_llm for f in model.findings)


def test_kubernetes_richer_security_checks() -> None:
    manifest = b"""apiVersion: apps/v1
kind: Deployment
metadata:
  name: risky-agent-runner
  namespace: prod
spec:
  selector:
    matchLabels:
      app: risky-runner
  template:
    metadata:
      labels:
        app: risky-runner
    spec:
      hostPID: true
      hostIPC: true
      securityContext:
        runAsUser: 0
        runAsNonRoot: false
      initContainers:
        - name: bootstrap-root
          image: busybox:1.36
          securityContext:
            privileged: true
      containers:
        - name: app
          image: myapp:1.0
          securityContext:
            capabilities:
              add: ["SYS_ADMIN", "NET_ADMIN"]
      volumes:
        - name: host-root
          hostPath:
            path: /var/run/docker.sock
"""
    arch = parse_input("risky.yaml", manifest, SourceKind.kubernetes)
    comp = arch.components[0]
    assert comp.privileged is True
    assert comp.metadata["host_pid"] is True
    assert comp.metadata["host_ipc"] is True
    assert comp.metadata["host_path_volumes"] == ["/var/run/docker.sock"]
    assert comp.metadata["dangerous_capabilities"] == ["NET_ADMIN", "SYS_ADMIN"]
    assert comp.metadata["privileged_init_containers"] == ["bootstrap-root"]
    assert comp.metadata["pod_security_context_root"] is True

    model = analyze(arch, "Risky K8s")
    titles = {f.title for f in model.findings}
    assert "Host filesystem mounted via hostPath volume" in titles
    assert "Shared host PID/IPC namespace exposure" in titles
    assert "Dangerous Linux capabilities granted" in titles
    assert "Privileged initContainer execution" in titles
    assert "Pod securityContext permits root execution" in titles


def test_kubernetes_cap_all_detected() -> None:
    manifest = b"""apiVersion: v1
kind: Pod
metadata:
  name: cap-all-pod
spec:
  containers:
    - name: worker
      image: worker:1
      securityContext:
        capabilities:
          add: ["ALL"]
"""
    arch = parse_input("pod.yaml", manifest, SourceKind.kubernetes)
    assert arch.components[0].metadata["dangerous_capabilities"] == ["ALL"]
    model = analyze(arch)
    assert any(f.title == "Dangerous Linux capabilities granted" for f in model.findings)


def test_diff_models_and_cli_fail_on(tmp_path: Path) -> None:
    base_mmd = tmp_path / "base.mmd"
    head_mmd = tmp_path / "head.mmd"
    base_mmd.write_text("flowchart LR\n user[Internet User] --> api[Public API]\n api --> db[(Orders DB)]\n")
    head_mmd.write_text(
        "flowchart LR\n"
        " user[Internet User] --> api[Public API]\n"
        " api --> agent[LLM Agent]\n"
        " agent --> mcp[MCP Tool Gateway]\n"
        " api --> db[(Orders DB)]\n"
    )

    base_json = tmp_path / "base.json"
    head_json = tmp_path / "head.json"
    assert main([str(base_mmd), "--json", str(base_json)]) == 0  # shorthand dispatch works!
    assert main(["analyze", str(head_mmd), "--json", str(head_json)]) == 0

    diff = diff_models(json.loads(base_json.read_text()), json.loads(head_json.read_text()))
    assert len(diff["added_findings"]) > 0
    assert diff["resolved_findings"] == []
    assert diff["unchanged_count"] > 0
    assert len(diff["added_attack_paths"]) >= 1
    assert diff["severity_delta"]["Critical"] >= 1 or diff["severity_delta"]["High"] >= 1
    assert should_fail(diff, "high") is True

    md_out = tmp_path / "diff.md"
    json_out = tmp_path / "diff.json"
    rc_fail = main(["diff", str(base_json), str(head_json), "--format", "md", "--out", str(md_out), "--fail-on", "high"])
    assert rc_fail == 1
    assert "# Threat Model Diff" in md_out.read_text()
    assert "Added Findings" in render_diff_markdown(diff)

    rc_json = main(["diff", str(base_json), str(head_json), "--format", "json", "--out", str(json_out)])
    assert rc_json == 0
    parsed = json.loads(json_out.read_text())
    assert len(parsed["added_findings"]) == len(diff["added_findings"])

    # Identical models should pass even with --fail-on low
    rc_pass = main(["diff", str(base_json), str(base_json), "--fail-on", "low"])
    assert rc_pass == 0


def test_html_report_escaping_and_cli_flag(tmp_path: Path) -> None:
    diagram = b"flowchart LR\n user[Internet <script>alert(1)</script>] --> agent[LLM Agent]\n"
    arch = parse_input("xss.mmd", diagram, SourceKind.mermaid)
    model = analyze(arch, title='Report <img src=x onerror="alert(1)">')
    html = render_html(model)
    assert "<!DOCTYPE html>" in html
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "&lt;img src=x onerror=&quot;alert(1)&quot;&gt;" in html
    assert "AML.T0051" in html

    out_html = tmp_path / "reports" / "executive.html"
    written = write_html(model, out_html)
    assert written == out_html and out_html.exists()

    cli_html = tmp_path / "cli-report.html"
    rc = main(["analyze", str(MERMAID_EXAMPLE), "--html", str(cli_html)])
    assert rc == 0
    assert "<!DOCTYPE html>" in cli_html.read_text()
