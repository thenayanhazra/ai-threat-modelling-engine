from __future__ import annotations

from collections import deque

from .models import Architecture, AttackPath, Component, Finding, ThreatModel
from .parsers import detect_ai_role

ATTACK = {
    "public_auth": ["T1078 Valid Accounts", "T1190 Exploit Public-Facing Application"],
    "dos": ["T1499 Endpoint Denial of Service"],
    "data_read": ["T1530 Data from Cloud Storage", "T1005 Data from Local System"],
    "data_write": ["T1565.001 Stored Data Manipulation"],
    "privileged": ["T1068 Exploitation for Privilege Escalation", "T1611 Escape to Host"],
    "host_escape": ["T1611 Escape to Host", "T1005 Data from Local System"],
    "host_ns": ["T1611 Escape to Host", "T1055 Process Injection"],
    "logging": ["T1070 Indicator Removal on Host"],
    "ai_prompt_injection": ["T1190 Exploit Public-Facing Application"],
    "ai_tool_abuse": ["T1059 Command and Scripting Interpreter", "T1068 Exploitation for Privilege Escalation"],
    "ai_exfil": ["T1041 Exfiltration Over C2 Channel", "T1530 Data from Cloud Storage"],
    "ai_poisoning": ["T1565.001 Stored Data Manipulation"],
    "ai_guardrail_bypass": ["T1562 Impair Defenses"],
}

ATLAS = {
    "prompt_injection": ["AML.T0051 LLM Prompt Injection"],
    "indirect_prompt_injection": ["AML.T0051.001 Indirect Prompt Injection"],
    "jailbreak_tool_abuse": ["AML.T0054 LLM Jailbreak"],
    "rag_poisoning": ["AML.T0048 External Harms / RAG & Vector Poisoning"],
    "model_exfil": ["AML.T0024 Exfiltration via ML Inference API"],
}

OWASP_AI = {
    "prompt_injection": ["OWASP LLM01:2025 Prompt Injection", "OWASP ASI01:2026 Agent Goal Hijack"],
    "tool_abuse": ["OWASP LLM06:2025 Excessive Agency", "OWASP ASI02:2026 Tool Misuse and Exploitation"],
    "rag_poisoning": ["OWASP LLM08:2025 Vector and Embedding Weaknesses", "OWASP LLM04:2025 Data and Model Poisoning"],
    "exfiltration": ["OWASP LLM02:2025 Sensitive Information Disclosure", "OWASP LLM07:2025 System Prompt Leakage"],
    "mcp_abuse": ["OWASP ASI02:2026 Tool Misuse and Exploitation", "OWASP ASI03:2026 Identity and Privilege Abuse"],
    "guardrail": ["OWASP LLM01:2025 Prompt Injection", "OWASP LLM05:2025 Improper Output Handling"],
}


def _finding(
    c: Component,
    stride: str,
    title: str,
    description: str,
    severity: str,
    evidence: list[str],
    recommendations: list[str],
    techniques: list[str],
    index: int,
    confidence: str | None = None,
    mitre_atlas: list[str] | None = None,
    owasp_llm: list[str] | None = None,
) -> Finding:
    return Finding(
        id=f"TM-{index:03d}",
        stride=stride,
        title=title,
        description=description,
        component=c.name,
        severity=severity,
        likelihood="Likely" if c.internet_exposed else "Possible",
        evidence=evidence,
        mitre_attack=techniques,
        mitre_atlas=mitre_atlas or [],
        owasp_llm=owasp_llm or [],
        recommendations=recommendations,
        confidence=confidence or c.confidence,
    )


def analyze(arch: Architecture, title: str = "Infrastructure Threat Model") -> ThreatModel:
    findings: list[Finding] = []
    i = 1
    by_id = {c.id: c for c in arch.components}
    connected_roles: dict[str, set[str]] = {}
    for flow in arch.flows:
        src = by_id.get(flow.source)
        dst = by_id.get(flow.target)
        if src and dst:
            dst_role = dst.ai_role or detect_ai_role(dst.id, dst.name, dst.kind)
            src_role = src.ai_role or detect_ai_role(src.id, src.name, src.kind)
            if dst_role:
                connected_roles.setdefault(src.id, set()).add(dst_role)
            if src_role:
                connected_roles.setdefault(dst.id, set()).add(src_role)

    has_ai_components = False

    for c in arch.components:
        if c.internet_exposed:
            findings.append(_finding(c, "Spoofing", "Externally reachable identity boundary", "An externally reachable component may be targeted through authentication abuse or public-facing exploitation.", "High", [f"Parser marked {c.kind} '{c.name}' externally exposed"], ["Verify the effective route and authentication boundary", "Use workload identity and short-lived credentials", "Rate-limit and monitor authentication failures"], ATTACK["public_auth"], i)); i += 1
            findings.append(_finding(c, "Denial of Service", "Public service resource exhaustion", "Untrusted traffic may exhaust application or platform capacity.", "High", [f"Public exposure detected on '{c.name}'"], ["Apply edge rate limiting and request bounds", "Define autoscaling ceilings and load shedding", "Exercise availability runbooks"], ATTACK["dos"], i)); i += 1
        if c.privileged:
            findings.append(_finding(c, "Elevation of Privilege", "Privileged execution increases escape impact", "Compromise may inherit root-equivalent, host, socket, or added-capability privileges.", "Critical", [f"Privileged execution signal detected for '{c.name}'", str(c.metadata)], ["Remove privileged mode, host access, and unnecessary capabilities", "Run as non-root with a read-only filesystem", "Apply seccomp/AppArmor and admission policy"], ATTACK["privileged"], i)); i += 1

        # Richer Kubernetes securityContext / hostPath / capabilities / initContainers findings
        host_paths = c.metadata.get("host_path_volumes")
        if isinstance(host_paths, list) and host_paths:
            findings.append(_finding(
                c,
                "Elevation of Privilege",
                "Host filesystem mounted via hostPath volume",
                "Mounting hostPath volumes exposes node filesystems and enables container escape or host secret theft.",
                "Critical",
                [f"Workload '{c.name}' mounts hostPath volume(s): {', '.join(str(p) for p in host_paths)}"],
                ["Replace hostPath mounts with PVC or ephemeral emptyDir volumes", "Enforce Pod Security Standards (Restricted) via admission policy"],
                ATTACK["host_escape"],
                i,
                "high",
            )); i += 1

        host_pid = bool(c.metadata.get("host_pid"))
        host_ipc = bool(c.metadata.get("host_ipc"))
        if host_pid or host_ipc:
            ns_flags = [flag for flag, enabled in (("hostPID", host_pid), ("hostIPC", host_ipc)) if enabled]
            findings.append(_finding(
                c,
                "Elevation of Privilege",
                "Shared host PID/IPC namespace exposure",
                "Sharing host process or IPC namespaces allows container workloads to inspect or signal host processes.",
                "Critical",
                [f"Workload '{c.name}' enables {', '.join(ns_flags)}"],
                ["Disable hostPID and hostIPC on pod templates", "Block host namespace sharing via admission policy"],
                ATTACK["host_ns"],
                i,
                "high",
            )); i += 1

        dangerous_caps = c.metadata.get("dangerous_capabilities")
        if isinstance(dangerous_caps, list) and dangerous_caps:
            findings.append(_finding(
                c,
                "Elevation of Privilege",
                "Dangerous Linux capabilities granted",
                "Granting high-risk Linux capabilities (SYS_ADMIN, NET_ADMIN, ALL) substantially lowers the bar for host escape or network tampering.",
                "Critical",
                [f"Workload '{c.name}' adds dangerous capabilities: {', '.join(str(cap) for cap in dangerous_caps)}"],
                ["Drop ALL Linux capabilities by default and add only minimal required capabilities", "Disallow SYS_ADMIN, NET_ADMIN, and ALL via admission policy"],
                ATTACK["privileged"],
                i,
                "high",
            )); i += 1

        priv_inits = c.metadata.get("privileged_init_containers")
        if isinstance(priv_inits, list) and priv_inits:
            findings.append(_finding(
                c,
                "Elevation of Privilege",
                "Privileged initContainer execution",
                "An initContainer runs with elevated privileges before application startup, expanding supply-chain and bootstrap escape risk.",
                "High",
                [f"Workload '{c.name}' defines privileged initContainer(s): {', '.join(str(n) for n in priv_inits)}"],
                ["Apply the same non-root, least-privilege securityContext to initContainers as main containers", "Avoid running bootstrap tasks as UID 0 or privileged"],
                ATTACK["privileged"],
                i,
                "high",
            )); i += 1

        if c.metadata.get("pod_security_context_root"):
            findings.append(_finding(
                c,
                "Elevation of Privilege",
                "Pod securityContext permits root execution",
                "Pod-level securityContext sets runAsUser: 0 or runAsNonRoot: false, allowing containers to run as root.",
                "High",
                [f"Workload '{c.name}' has permissive pod-level securityContext (runAsUser=0 or runAsNonRoot=false)"],
                ["Set pod-level runAsNonRoot: true and a non-zero runAsUser", "Enforce Restricted Pod Security Standard"],
                ATTACK["privileged"],
                i,
                "high",
            )); i += 1

        if c.stores_data:
            findings.append(_finding(c, "Information Disclosure", "Data-access controls require validation", "Stored data may be exposed through identity, network, or encryption weaknesses.", "High", [f"'{c.name}' classified as a data-bearing asset"], ["Classify data and verify least-privilege access", "Verify encryption and key rotation", "Enable data-plane access logs"], ATTACK["data_read"], i)); i += 1
            findings.append(_finding(c, "Tampering", "Unauthorized data modification", "Compromised identities or workloads may alter stored records.", "High", [f"Write-capable asset '{c.name}' inferred"], ["Separate read and write roles", "Enable immutable or versioned recovery", "Alert on anomalous writes"], ATTACK["data_write"], i)); i += 1
        if c.logging_enabled is False:
            findings.append(_finding(c, "Repudiation", "Security logging explicitly disabled", "An actor may perform actions without sufficient attribution evidence.", "High", [f"Logging disabled for '{c.name}'"], ["Enable centralized security logs", "Protect logs from alteration and define retention"], ATTACK["logging"], i, "high")); i += 1

        # AI & Agentic Security Threat Rules (MITRE ATLAS + OWASP LLM/Agentic)
        ai_role = c.ai_role or detect_ai_role(c.id, c.name, c.kind)
        if ai_role:
            has_ai_components = True
            neighbors = connected_roles.get(c.id, set())

            if ai_role == "llm":
                findings.append(_finding(
                    c,
                    "Tampering",
                    "LLM prompt injection and instruction override",
                    "Untrusted user inputs or retrieved context may hijack model instructions and alter agent execution goals.",
                    "Critical" if c.internet_exposed else "High",
                    [f"AI component '{c.name}' classified as LLM/agent orchestrator"],
                    ["Separate system instructions from untrusted data with structured delimiters", "Enforce input/output guardrails and least-privilege tool scoping", "Continuously red-team with direct and indirect prompt injection suites"],
                    ATTACK["ai_prompt_injection"],
                    i,
                    mitre_atlas=ATLAS["prompt_injection"],
                    owasp_llm=OWASP_AI["prompt_injection"],
                )); i += 1

                findings.append(_finding(
                    c,
                    "Elevation of Privilege",
                    "LLM jailbreak and unauthorized tool abuse",
                    "Adversarial prompting or multi-turn escalation may bypass safety boundaries and trigger unintended downstream tool calls.",
                    "Critical" if ("mcp_server" in neighbors or c.privileged) else "High",
                    [f"AI component '{c.name}' classified as LLM/agent orchestrator" + (" connected to MCP/tool gateway" if "mcp_server" in neighbors else "")],
                    ["Require explicit human-in-the-loop approval for state-changing or destructive tools", "Enforce strict parameter schema validation and per-user authorization outside the model"],
                    ATTACK["ai_tool_abuse"],
                    i,
                    mitre_atlas=ATLAS["jailbreak_tool_abuse"],
                    owasp_llm=OWASP_AI["tool_abuse"],
                )); i += 1

                findings.append(_finding(
                    c,
                    "Information Disclosure",
                    "Model, prompt, or sensitive context exfiltration",
                    "Prompt extraction or side-channel tool calls may leak system prompts, proprietary model context, or tenant data.",
                    "High",
                    [f"AI component '{c.name}' processes potentially sensitive prompts and context"],
                    ["Never embed secrets or raw credentials in system prompts", "Apply egress filtering and PII/secret redaction on model outputs"],
                    ATTACK["ai_exfil"],
                    i,
                    mitre_atlas=ATLAS["model_exfil"],
                    owasp_llm=OWASP_AI["exfiltration"],
                )); i += 1

            elif ai_role == "vector_db":
                findings.append(_finding(
                    c,
                    "Tampering",
                    "RAG and vector store data poisoning",
                    "Maliciously crafted documents or embeddings ingested into the vector store can deliver persistent indirect prompt injections to downstream LLMs.",
                    "Critical" if c.internet_exposed else "High",
                    [f"AI component '{c.name}' classified as vector DB / RAG embedding store"],
                    ["Validate and sanitize ingested documents before indexing", "Enforce provenance tracking, content signing, and ingestion access controls", "Scan retrieved chunks for embedded instruction patterns before passing to the LLM"],
                    ATTACK["ai_poisoning"],
                    i,
                    mitre_atlas=[*ATLAS["rag_poisoning"], *ATLAS["indirect_prompt_injection"]],
                    owasp_llm=OWASP_AI["rag_poisoning"],
                )); i += 1

                findings.append(_finding(
                    c,
                    "Information Disclosure",
                    "Cross-tenant embedding and RAG context exfiltration",
                    "Weak tenant isolation or broad retrieval filters in a vector store may expose sensitive documents across users or tenants.",
                    "High",
                    [f"AI component '{c.name}' stores searchable embeddings/documents for RAG"],
                    ["Enforce strict per-tenant metadata filters at query time before returning chunks", "Apply document-level ACLs synchronized with source repositories"],
                    ATTACK["ai_exfil"],
                    i,
                    mitre_atlas=ATLAS["model_exfil"],
                    owasp_llm=OWASP_AI["exfiltration"],
                )); i += 1

            elif ai_role == "mcp_server":
                findings.append(_finding(
                    c,
                    "Elevation of Privilege",
                    "MCP tool poisoning, rug-pull, and confused-deputy abuse",
                    "Malicious or compromised MCP tool definitions, mutable schemas, or unvalidated parameters can hijack agent actions and execute unauthorized operations.",
                    "Critical" if (c.internet_exposed or c.privileged) else "High",
                    [f"AI component '{c.name}' classified as MCP server / tool gateway"],
                    ["Pin tool manifests and verify cryptographic hashes or schema immutability across calls", "Enforce scoped OAuth/RBAC tokens per tool invocation instead of shared ambient credentials", "Audit MCP server tools, prompts, and resources continuously"],
                    ATTACK["ai_tool_abuse"],
                    i,
                    mitre_atlas=[*ATLAS["jailbreak_tool_abuse"], *ATLAS["indirect_prompt_injection"]],
                    owasp_llm=OWASP_AI["mcp_abuse"],
                )); i += 1

                findings.append(_finding(
                    c,
                    "Information Disclosure",
                    "Data exfiltration through MCP tool invocation",
                    "Indirect prompt injection can coerce an agent into invoking MCP tools to exfiltrate secrets, files, or internal records.",
                    "High",
                    [f"AI component '{c.name}' brokers external/internal tool access for agents"],
                    ["Restrict outbound network egress from MCP servers", "Log all tool invocations with caller identity and argument digests", "Apply DLP/secret scanning to tool responses and outbound arguments"],
                    ATTACK["ai_exfil"],
                    i,
                    mitre_atlas=ATLAS["model_exfil"],
                    owasp_llm=OWASP_AI["exfiltration"],
                )); i += 1

            elif ai_role == "guardrail":
                findings.append(_finding(
                    c,
                    "Tampering",
                    "Prompt guardrail bypass and filter evasion",
                    "Encoding tricks, multi-turn escalation, or indirect payloads may evade standalone prompt filters if not paired with architectural isolation.",
                    "High" if c.internet_exposed else "Medium",
                    [f"AI component '{c.name}' classified as prompt/safety guardrail"],
                    ["Treat guardrails as defense-in-depth rather than the sole security boundary", "Evaluate guardrails against obfuscated, indirect RAG, and multi-turn test suites"],
                    ATTACK["ai_guardrail_bypass"],
                    i,
                    mitre_atlas=[*ATLAS["prompt_injection"], *ATLAS["jailbreak_tool_abuse"]],
                    owasp_llm=OWASP_AI["guardrail"],
                )); i += 1

    paths = _paths(arch)
    ordered = sorted(findings, key=lambda f: ({"Critical": 0, "High": 1, "Medium": 2, "Low": 3}[f.severity], f.id))
    recs = list(dict.fromkeys(r for f in ordered for r in f.recommendations))[:12]
    if not arch.components:
        arch.warnings.append("No components were parsed; no threat coverage is claimed.")
    summary = f"Parsed {len(arch.components)} components and {len(arch.flows)} relationships; produced {len(findings)} candidate threats and {len(paths)} plausible paths. {len(arch.warnings)} parser warnings require review."
    methodology = (
        "Ruleset 2026.07 uses evidence-tagged STRIDE candidates with Enterprise ATT&CK v18, MITRE ATLAS, and OWASP LLM/Agentic mappings. Severity is preliminary; confidence reflects source certainty."
        if has_ai_components
        else "Ruleset 2026.07 uses evidence-tagged STRIDE candidates and context-specific Enterprise ATT&CK v18 mappings. Severity is preliminary; confidence reflects source certainty."
    )
    return ThreatModel(
        title=title,
        summary=summary,
        architecture=arch,
        findings=ordered,
        attack_paths=paths,
        recommendations=recs,
        methodology=methodology,
        disclaimer="Decision support only. Candidate findings, inferred relationships, assumptions, and effective controls require human validation before risk acceptance.",
    )


def _paths(arch: Architecture) -> list[AttackPath]:
    graph: dict[str, list[str]] = {}
    by_id = {c.id: c for c in arch.components}
    for f in arch.flows:
        if f.source in by_id and f.target in by_id:
            graph.setdefault(f.source, []).append(f.target)
    paths: list[AttackPath] = []
    seen_paths: set[tuple[str, ...]] = set()
    for start in (c for c in arch.components if c.internet_exposed):
        queue = deque([(start.id, [start.id])])
        expanded = 0
        while queue and expanded < 10000 and len(paths) < 100:
            node, route = queue.popleft()
            expanded += 1
            if len(route) > 8:
                continue
            target_comp = by_id[node]
            is_high_impact = target_comp.stores_data or target_comp.privileged or target_comp.ai_role in {"vector_db", "mcp_server"}
            if node != start.id and is_high_impact:
                key = tuple(route)
                if key not in seen_paths:
                    seen_paths.add(key)
                    names = [by_id[x].name for x in route]
                    paths.append(AttackPath(
                        id=f"AP-{len(paths)+1:03d}",
                        title=f"External entry to {names[-1]}",
                        steps=names,
                        severity="Critical" if (target_comp.privileged or target_comp.ai_role == "mcp_server") else "High",
                        rationale="Declared or inferred relationships connect an external entry to a high-impact asset; reachability requires validation.",
                        mitre_attack=["T1190 Exploit Public-Facing Application", "T1021 Remote Services"],
                        confidence="medium",
                    ))
            for nxt in graph.get(node, []):
                if nxt not in route:
                    queue.append((nxt, route + [nxt]))
    return paths
