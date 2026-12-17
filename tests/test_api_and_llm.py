import asyncio
import json

import httpx
from fastapi.testclient import TestClient
from openai import AuthenticationError, NotFoundError

from threat_modelling_engine import llm
from threat_modelling_engine.engine import analyze
from threat_modelling_engine.main import app
from threat_modelling_engine.models import SourceKind
from threat_modelling_engine.parsers import parse_input

client = TestClient(app)


def test_api_analyze_valid_mermaid_returns_200():
    resp = client.post(
        "/v1/analyze",
        files={"file": ("arch.mmd", b"flowchart LR\nuser[Internet User] --> api[Public API]\napi --> db[(DB)]", "text/plain")},
        data={"kind": "mermaid", "title": "Test"},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert any(f["stride"] == "Spoofing" for f in body["findings"])
    assert body["attack_paths"]


def test_api_malformed_hcl_returns_422_on_analyze_and_pdf():
    bad_hcl = b'resource "aws_s3_bucket" "broken" { unclosed = ['
    for endpoint in ("/v1/analyze", "/v1/report.pdf"):
        resp = client.post(
            endpoint,
            files={"file": ("broken.tf", bad_hcl, "text/plain")},
            data={"kind": "terraform"},
        )
        assert resp.status_code == 422


def test_api_malformed_xml_returns_422_on_analyze_and_pdf():
    bad_xml = b"<mxfile><unclosed>"
    for endpoint in ("/v1/analyze", "/v1/report.pdf"):
        resp = client.post(
            endpoint,
            files={"file": ("broken.drawio", bad_xml, "application/xml")},
            data={"kind": "drawio"},
        )
        assert resp.status_code == 422


def test_api_json_decode_error_returns_422_on_pdf(monkeypatch):
    def _boom(*args, **kwargs):
        raise json.JSONDecodeError("Expecting value", "{", 0)

    monkeypatch.setattr("threat_modelling_engine.main.parse_input", _boom)
    for endpoint in ("/v1/analyze", "/v1/report.pdf"):
        resp = client.post(
            endpoint,
            files={"file": ("input.mmd", b"flowchart LR\na --> b", "text/plain")},
            data={"kind": "mermaid"},
        )
        assert resp.status_code == 422


def test_llm_api_errors_fall_back_deterministically(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "sk-invalid")
    monkeypatch.setenv("ENABLE_LLM", "true")
    arch = parse_input("arch.mmd", b"flowchart LR\nuser[Internet User] --> api[Public API]", SourceKind.mermaid)
    base_model = analyze(arch)

    req = httpx.Request("POST", "https://api.openai.com/v1/chat/completions")

    for err in (
        AuthenticationError("bad key", response=httpx.Response(401, request=req), body=None),
        NotFoundError("no such model", response=httpx.Response(404, request=req), body=None),
    ):
        class _FakeCompletions:
            async def create(self, *args, _err=err, **kwargs):
                raise _err

        class _FakeChat:
            completions = _FakeCompletions()

        class _FakeClient:
            def __init__(self, *args, **kwargs):
                self.chat = _FakeChat()

        monkeypatch.setattr(llm, "AsyncOpenAI", _FakeClient)
        result = asyncio.run(llm.enrich(base_model.model_copy(deep=True)))
        assert result.ai_enriched is False
        assert any("deterministic output retained" in w for w in result.architecture.warnings)
