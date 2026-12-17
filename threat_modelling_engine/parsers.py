from __future__ import annotations

import re
from io import BytesIO
from pathlib import Path
from typing import Any

import hcl2
import yaml
from defusedxml.ElementTree import parse as xml_parse

from .models import Architecture, Component, DataFlow, SourceKind

MAX_COMPONENTS = 2000
MAX_FLOWS = 5000


def _id(value: str) -> str:
    return re.sub(r"[^a-zA-Z0-9_.-]+", "-", value.strip()).strip("-").lower() or "unknown"


def _store(value: str) -> bool:
    return bool(re.search(r"db|database|bucket|store|queue|secret|volume|dynamodb|storage", value, re.IGNORECASE))


def _finish(arch: Architecture, parser: str, parsed: int, total: int) -> Architecture:
    if len(arch.components) > MAX_COMPONENTS or len(arch.flows) > MAX_FLOWS:
        raise ValueError("Architecture exceeds component or flow complexity limits")
    arch.coverage = {"parser": parser, "parsed_objects": parsed, "input_objects": total,
                     "coverage_percent": round(100 * parsed / total, 1) if total else 0}
    return arch


_EXPOSED_NODE_RE = re.compile(
    r"\b(internet|public|external|user|client|browser|ingress|gateway|edge|cdn|waf)\b",
    re.IGNORECASE,
)
_EXTERNAL_ORIGIN_RE = re.compile(
    r"\b(internet|external|user|client|browser)\b",
    re.IGNORECASE,
)


def _is_exposed_node(node_id: str, label: str) -> bool:
    return bool(_EXPOSED_NODE_RE.search(node_id) or _EXPOSED_NODE_RE.search(label))


def _is_external_origin(node_id: str, label: str) -> bool:
    return bool(_EXTERNAL_ORIGIN_RE.search(node_id) or _EXTERNAL_ORIGIN_RE.search(label))


def parse_mermaid(text: str) -> Architecture:
    arch, nodes = Architecture(), {}
    edge = re.compile(r'^\s*([\w.-]+)(?:\[+"?([^\]"]+)"?\]+|\(+"?([^\)"]+)"?\)+)?\s*(-->|---|-.->|==>)(?:\|([^|]+)\|)?\s*([\w.-]+)(?:\[+"?([^\]"]+)"?\]+|\(+"?([^\)"]+)"?\)+)?')
    meaningful = [line for line in text.splitlines() if line.strip() and not line.lstrip().startswith(("%%", "flowchart", "graph", "subgraph", "end"))]
    for line in meaningful:
        m = edge.search(line)
        if not m:
            arch.warnings.append(f"Unsupported Mermaid statement: {line.strip()[:120]}")
            continue
        src, sl1, sl2, arrow, label, dst, dl1, dl2 = m.groups()
        src_label = (sl1 or sl2 or "").strip("()")
        dst_label = (dl1 or dl2 or "").strip("()")
        if src_label or src not in nodes:
            nodes[src] = src_label or src
        if dst_label or dst not in nodes:
            nodes[dst] = dst_label or dst
        arch.flows.append(DataFlow(source=_id(src), target=_id(dst), label=(label or "connects").strip()))
        if arrow == "---":
            arch.flows.append(DataFlow(source=_id(dst), target=_id(src), label=(label or "connects").strip()))
    external_origins = {_id(k) for k, v in nodes.items() if _is_external_origin(k, v)}
    directly_targeted = {f.target for f in arch.flows if f.source in external_origins}
    arch.components = [
        Component(
            id=_id(k),
            name=v,
            internet_exposed=_is_exposed_node(k, v) or _id(k) in directly_targeted,
            stores_data=_store(v),
        )
        for k, v in nodes.items()
    ]
    return _finish(arch, "mermaid-subset", len(meaningful) - len(arch.warnings), len(meaningful))


def parse_drawio(data: bytes) -> Architecture:
    root, arch, names = xml_parse(BytesIO(data)).getroot(), Architecture(), {}
    cells = list(root.iter("mxCell"))
    for cell in cells:
        cid = cell.get("id", "")
        value = re.sub(r"<[^>]+>", "", cell.get("value", "")).strip()
        if cell.get("vertex") == "1" and value:
            names[cid] = value
    for cell in cells:
        if cell.get("edge") == "1":
            src, dst = cell.get("source"), cell.get("target")
            if src in names and dst in names:
                arch.flows.append(DataFlow(source=_id(src or ""), target=_id(dst or ""), label=re.sub(r"<[^>]+>", "", cell.get("value") or "connects")))
            else:
                arch.warnings.append(f"Ignored unconnected draw.io edge {cell.get('id', 'unknown')}")
    external_origins = {_id(cid) for cid, val in names.items() if _is_external_origin(cid, val)}
    directly_targeted = {f.target for f in arch.flows if f.source in external_origins}
    arch.components = [
        Component(
            id=_id(cid),
            name=value,
            internet_exposed=_is_exposed_node(cid, value) or _id(cid) in directly_targeted,
            stores_data=_store(value),
        )
        for cid, value in names.items()
    ]
    return _finish(arch, "drawio-xml", len(arch.components) + len(arch.flows), len(cells))


def _port_public(port: Any) -> bool:
    value = str(port.get("published", "")) if isinstance(port, dict) else str(port)
    return bool(value) and not value.startswith("127.0.0.1:") and not value.startswith("localhost:")


def parse_compose(root: dict[str, Any]) -> Architecture:
    arch = Architecture()
    services = root.get("services") or {}
    for name, raw_spec in services.items():
        spec = raw_spec if isinstance(raw_spec, dict) else {}
        ports, volumes = spec.get("ports") or [], spec.get("volumes") or []
        caps = spec.get("cap_add") or []
        dangerous_mount = any("/var/run/docker.sock" in str(v) or str(v).startswith("/") for v in volumes)
        privileged = bool(spec.get("privileged") or spec.get("user") in {"0", 0, "root"} or caps or dangerous_mount)
        logging_cfg = spec.get("logging")
        logging_enabled: bool | None = None
        if isinstance(logging_cfg, dict) and str(logging_cfg.get("driver") or "").strip().lower() == "none":
            logging_enabled = False
        metadata = {"image": spec.get("image", ""), "ports": ports, "networks": spec.get("networks") or [],
                    "host_network": spec.get("network_mode") == "host", "dangerous_mount": dangerous_mount,
                    "capabilities_added": caps, "resource_limits": bool((spec.get("deploy") or {}).get("resources"))}
        arch.components.append(Component(id=_id(name), name=name, kind="container", internet_exposed=any(_port_public(p) for p in ports) or metadata["host_network"], privileged=privileged, stores_data=_store(name), logging_enabled=logging_enabled, metadata=metadata, confidence="high"))
    for name, raw_spec in services.items():
        spec = raw_spec if isinstance(raw_spec, dict) else {}
        dependencies = spec.get("depends_on") or []
        if isinstance(dependencies, dict): dependencies = list(dependencies)
        for dep in dependencies:
            if dep in services: arch.flows.append(DataFlow(source=_id(name), target=_id(dep), label="dependency (reachability unverified)"))
        links = spec.get("links") or []
        for dep in links:
            target = str(dep).split(":", 1)[0]
            if target in services: arch.flows.append(DataFlow(source=_id(name), target=_id(target), label="link"))
    arch.assumptions.append("Compose dependencies do not prove network reachability; confirm networks and application protocols.")
    return _finish(arch, "compose-safe-yaml", len(services), len(services))


def _labels_match(selector: dict[str, Any], labels: dict[str, Any]) -> bool:
    return bool(selector) and all(labels.get(k) == v for k, v in selector.items())


def parse_kubernetes(documents: list[dict[str, Any]]) -> Architecture:
    arch, objects = Architecture(), []
    for doc in documents:
        kind = doc.get("kind") or "Unknown"
        meta = doc.get("metadata") or {}
        spec = doc.get("spec") or {}
        name = meta.get("name") or "unnamed"
        ns = meta.get("namespace") or "default"
        cid = _id(f"{ns}.{kind}.{name}")
        template = spec.get("template") or {}
        pod = (template.get("spec") or {}) if kind in {"Deployment", "StatefulSet", "DaemonSet", "Job"} else spec
        containers = [c for c in (pod.get("containers") or []) if isinstance(c, dict)]
        contexts = [(c.get("securityContext") or {}) for c in containers]
        privileged = any(x.get("privileged") or x.get("runAsUser") == 0 or x.get("allowPrivilegeEscalation") is True for x in contexts) or pod.get("hostNetwork") is True
        annotations = meta.get("annotations") or {}
        exposed = kind in {"Ingress", "Gateway"} or (kind == "Service" and spec.get("type") in {"LoadBalancer", "NodePort"} and annotations.get("service.beta.kubernetes.io/aws-load-balancer-scheme") != "internal")
        template_meta = template.get("metadata") or {}
        labels = template_meta.get("labels") or meta.get("labels") or {}
        selector = spec.get("selector") or {}
        if isinstance(selector, dict) and isinstance(selector.get("matchLabels"), dict):
            selector = selector["matchLabels"]
        log_ann = str(annotations.get("logging") or annotations.get("logging.enabled") or "").strip().lower()
        logging_enabled: bool | None = False if log_ann in {"false", "none", "disabled"} else None
        metadata = {"namespace": ns, "labels": labels, "selector": selector, "service_account": pod.get("serviceAccountName") or "default", "host_network": bool(pod.get("hostNetwork", False))}
        arch.components.append(Component(id=cid, name=f"{kind}/{name}", kind=kind, internet_exposed=exposed, privileged=privileged, stores_data=kind in {"PersistentVolume", "PersistentVolumeClaim", "Secret"}, logging_enabled=logging_enabled, metadata=metadata, confidence="high"))
        objects.append((doc, cid, ns, kind, name))
    by_kind_name = {(ns, kind, name): cid for _, cid, ns, kind, name in objects}
    workloads = [(c, c.metadata.get("labels") or {}, c.metadata.get("namespace")) for c in arch.components if c.kind in {"Deployment", "StatefulSet", "DaemonSet", "Job"}]
    for doc, cid, ns, kind, name in objects:
        spec = doc.get("spec") or {}
        if kind == "Service":
            for workload, labels, wns in workloads:
                if wns == ns and _labels_match(spec.get("selector") or {}, labels): arch.flows.append(DataFlow(source=cid, target=workload.id, label="selects"))
        if kind == "Ingress":
            rules = [r for r in (spec.get("rules") or []) if isinstance(r, dict)]
            backends = [
                ((p.get("backend") or {}).get("service") or {}).get("name")
                for r in rules
                for p in ((r.get("http") or {}).get("paths") or [])
                if isinstance(p, dict)
            ]
            default = ((spec.get("defaultBackend") or {}).get("service") or {}).get("name")
            for svc in [*backends, default]:
                target = by_kind_name.get((ns, "Service", svc)) if svc else None
                if target: arch.flows.append(DataFlow(source=cid, target=target, label="routes"))
        if kind in {"Deployment", "StatefulSet", "DaemonSet", "Job"}:
            pod = (spec.get("template") or {}).get("spec") or {}
            refs = []
            for c in pod.get("containers") or []:
                if not isinstance(c, dict):
                    continue
                refs += [(x.get("secretRef") or {}).get("name") for x in (c.get("envFrom") or []) if isinstance(x, dict)]
                refs += [((x.get("valueFrom") or {}).get("secretKeyRef") or {}).get("name") for x in (c.get("env") or []) if isinstance(x, dict)]
            for volume in pod.get("volumes") or []:
                if not isinstance(volume, dict):
                    continue
                refs.append((volume.get("secret") or {}).get("secretName"))
                claim = (volume.get("persistentVolumeClaim") or {}).get("claimName")
                if claim:
                    target = by_kind_name.get((ns, "PersistentVolumeClaim", claim))
                    if target: arch.flows.append(DataFlow(source=cid, target=target, label="mounts"))
            for secret in filter(None, refs):
                target = by_kind_name.get((ns, "Secret", secret))
                if target: arch.flows.append(DataFlow(source=cid, target=target, label="reads"))
    arch.assumptions.append("NetworkPolicy, service mesh, cloud IAM, and runtime reachability require additional evidence.")
    return _finish(arch, "kubernetes-safe-yaml", len(objects), len(documents))


def _walk_refs(value: Any) -> set[str]:
    refs: set[str] = set()
    if isinstance(value, str): refs.update(re.findall(r"(?:\$\{)?([a-zA-Z0-9_]+\.[a-zA-Z0-9_-]+)\.[a-zA-Z0-9_]+", value))
    elif isinstance(value, dict):
        for child in value.values(): refs |= _walk_refs(child)
    elif isinstance(value, list):
        for child in value: refs |= _walk_refs(child)
    return refs


def parse_terraform(text: str) -> Architecture:
    parsed, arch = hcl2.loads(text), Architecture()
    resources: dict[str, dict[str, Any]] = {}
    for group in parsed.get("resource") or []:
        for typ, named in group.items():
            for name, body in named.items(): resources[f"{typ}.{name}"] = body or {}
    for name, body in resources.items():
        typ = name.split(".", 1)[0]
        serialized = str(body)
        exposed = bool(re.search(r"0\.0\.0\.0/0|::/0", serialized) or body.get("publicly_accessible") is True or body.get("map_public_ip_on_launch") is True)
        logging_enabled = False if body.get("logging_enabled") is False or body.get("enable_logging") is False else None
        arch.components.append(Component(id=_id(name), name=name, kind=typ, internet_exposed=exposed, privileged=body.get("privileged") is True, stores_data=_store(typ), logging_enabled=logging_enabled, metadata={"source": "HCL AST"}, confidence="medium"))
    for source, body in resources.items():
        for ref in _walk_refs(body):
            if ref in resources and ref != source: arch.flows.append(DataFlow(source=_id(source), target=_id(ref), label="references"))
    arch.assumptions.append("Evaluate a Terraform plan to resolve variables, modules, provider defaults, and effective values.")
    return _finish(arch, "python-hcl2-ast", len(resources), len(resources))


def parse_yaml(text: str, kind: SourceKind) -> Architecture:
    documents = [d for d in yaml.safe_load_all(text) if isinstance(d, dict)]
    return parse_compose(documents[0] if documents else {}) if kind == SourceKind.compose else parse_kubernetes(documents)


def parse_input(filename: str, data: bytes, declared: SourceKind | None = None, max_bytes: int = 5 * 1024 * 1024) -> Architecture:
    if not data: raise ValueError("Input file is empty")
    if len(data) > max_bytes: raise ValueError(f"File exceeds the {max_bytes} byte safety limit")
    suffix = Path(filename).suffix.lower()
    kind = declared or {".drawio": SourceKind.drawio, ".mmd": SourceKind.mermaid, ".mermaid": SourceKind.mermaid, ".tf": SourceKind.terraform}.get(suffix)
    if kind == SourceKind.drawio: return parse_drawio(data)
    text = data.decode("utf-8", errors="strict")
    if kind == SourceKind.mermaid: return parse_mermaid(text)
    if kind == SourceKind.terraform: return parse_terraform(text)
    if kind in {SourceKind.kubernetes, SourceKind.compose}: return parse_yaml(text, kind)
    raise ValueError("Unsupported or ambiguous format; declare kind for YAML files")
