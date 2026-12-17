from threat_modelling_engine.engine import analyze
from threat_modelling_engine.models import SourceKind
from threat_modelling_engine.parsers import parse_input


def test_mermaid_attack_path():
    arch = parse_input("arch.mmd", b"flowchart LR\n internet[Public API] --> app[App]\n app --> db[(Customer DB)]", SourceKind.mermaid)
    arch.components[0].internet_exposed = True
    model = analyze(arch)
    assert any(f.stride == "Spoofing" for f in model.findings)
    assert model.attack_paths[0].steps[-1] == "Customer DB"


def test_compose_privileged_and_exposed():
    data = b"services:\n  web:\n    image: nginx\n    ports: ['80:80']\n    privileged: true\n"
    model = analyze(parse_input("compose.yml", data, SourceKind.compose))
    assert {f.severity for f in model.findings} >= {"Critical", "High"}


def test_terraform_public_store():
    data = b'resource "aws_s3_bucket" "records" {\n cidr = "0.0.0.0/0"\n}'
    model = analyze(parse_input("main.tf", data))
    assert any(f.stride == "Information Disclosure" for f in model.findings)


def test_compose_local_port_not_public():
    data = b"services:\n  web:\n    image: nginx\n    ports: ['127.0.0.1:8080:80']\n"
    model = analyze(parse_input("compose.yml", data, SourceKind.compose))
    assert not any(f.stride == "Spoofing" for f in model.findings)


def test_kubernetes_ingress_service_workload_path():
    data = b'''apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: api}\nspec:\n  selector: {matchLabels: {app: api}}\n  template:\n    metadata: {labels: {app: api}}\n    spec: {containers: [{name: api, image: api:1}]}\n---\napiVersion: v1\nkind: Service\nmetadata: {name: api}\nspec: {selector: {app: api}, ports: [{port: 80}]}\n---\napiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata: {name: public}\nspec:\n  rules: [{http: {paths: [{path: /, pathType: Prefix, backend: {service: {name: api, port: {number: 80}}}}]}}]\n'''
    arch = parse_input("k8s.yml", data, SourceKind.kubernetes)
    assert len(arch.flows) == 2
    assert any(c.internet_exposed for c in arch.components)


def test_logging_unknown_does_not_create_repudiation_noise():
    arch = parse_input("arch.mmd", b"flowchart LR\n a[App] --> b[Worker]", SourceKind.mermaid)
    assert not any(f.stride == "Repudiation" for f in analyze(arch).findings)


def test_mermaid_example_infers_exposure_and_attack_paths():
    from pathlib import Path

    example = Path(__file__).resolve().parent.parent / "examples" / "architecture.mmd"
    arch = parse_input(example.name, example.read_bytes(), SourceKind.mermaid)
    exposed = {c.name for c in arch.components if c.internet_exposed}
    assert "Internet User" in exposed
    assert "Public API" in exposed
    model = analyze(arch)
    strides = {f.stride for f in model.findings}
    assert {"Spoofing", "Denial of Service", "Information Disclosure", "Tampering"} <= strides
    assert any(path.steps[-1] == "Customer Database" for path in model.attack_paths)


def test_drawio_infers_internet_exposure_and_attack_path():
    xml = b"""<mxfile><diagram><mxGraphModel><root>
        <mxCell id="0"/><mxCell id="1" parent="0"/>
        <mxCell id="user" value="External User" vertex="1" parent="1"/>
        <mxCell id="svc" value="Backend Service" vertex="1" parent="1"/>
        <mxCell id="db" value="Orders Database" vertex="1" parent="1"/>
        <mxCell id="e1" edge="1" source="user" target="svc" parent="1"/>
        <mxCell id="e2" edge="1" source="svc" target="db" parent="1"/>
    </root></mxGraphModel></diagram></mxfile>"""
    arch = parse_input("arch.drawio", xml, SourceKind.drawio)
    by_name = {c.name: c for c in arch.components}
    assert by_name["External User"].internet_exposed is True
    assert by_name["Backend Service"].internet_exposed is True
    assert by_name["Orders Database"].internet_exposed is False
    model = analyze(arch)
    assert any(f.stride == "Spoofing" for f in model.findings)
    assert any(p.steps[-1] == "Orders Database" for p in model.attack_paths)


def test_compose_logging_none_triggers_repudiation():
    data = b"services:\n  api:\n    image: app:1\n    logging:\n      driver: none\n"
    model = analyze(parse_input("compose.yml", data, SourceKind.compose))
    assert any(f.stride == "Repudiation" for f in model.findings)


def test_kubernetes_handles_explicit_yaml_null_fields():
    data = b"""apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
  namespace: null
  labels: null
  annotations: null
spec:
  selector: null
  template:
    metadata: null
    spec:
      containers: null
      volumes: null
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: edge
spec:
  rules:
    - http: null
  defaultBackend: null
---
apiVersion: v1
kind: Service
metadata: null
spec: null
"""
    arch = parse_input("k8s-nulls.yaml", data, SourceKind.kubernetes)
    assert len(arch.components) == 3
    model = analyze(arch)
    assert any(f.stride == "Spoofing" for f in model.findings)
