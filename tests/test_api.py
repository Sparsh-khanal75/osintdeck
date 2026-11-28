import json

import pytest
from fastapi.testclient import TestClient

from osintdeck.config import Settings
from osintdeck.core.models import Finding, ModuleResult, Severity
from osintdeck.core.report import build_report, summarize, to_markdown
from osintdeck.web.app import _safe_filename, create_app


@pytest.fixture
def api(fake_dns) -> TestClient:
    fake_dns({})
    settings = Settings(_env_file=None, rate_limit_per_minute=5, max_upload_mb=1)
    with TestClient(create_app(settings)) as client:
        yield client


def test_health_and_security_headers(api: TestClient) -> None:
    r = api.get("/api/health")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"
    assert "default-src 'self'" in r.headers["content-security-policy"]
    assert r.headers["x-frame-options"] == "DENY"


def test_index_and_static(api: TestClient) -> None:
    page = api.get("/")
    assert page.status_code == 200
    assert "OSINT" in page.text
    assert api.get("/static/app.js").status_code == 200


def test_modules_endpoint(api: TestClient) -> None:
    modules = api.get("/api/modules").json()
    names = {m["name"] for m in modules}
    assert "dns" in names and "typosquat" in names
    vt = next(m for m in modules if m["name"] == "virustotal")
    assert vt["available"] is False


def test_detect(api: TestClient) -> None:
    body = api.post("/api/detect", json={"target": "8.8.8.8"}).json()
    assert body["type"] == "ip"
    assert "ip-intel" in body["modules"]


def test_run_ioc_extract(api: TestClient) -> None:
    r = api.post("/api/run", json={"module": "ioc-extract", "target": "beacon to 45.33.32[.]156"})
    assert r.status_code == 200
    assert r.json()["data"]["iocs"]["ipv4"] == ["45.33.32.156"]


def test_run_unknown_module(api: TestClient) -> None:
    assert api.post("/api/run", json={"module": "nope", "target": "x"}).status_code == 404


def test_file_forensics_only_via_upload(api: TestClient) -> None:
    r = api.post("/api/run", json={"module": "file-forensics", "target": "/etc/passwd"})
    assert r.status_code == 400
    r = api.post("/api/scan", json={"target": "/etc/passwd", "modules": ["file-forensics"]})
    assert r.status_code == 400


def test_scan_validation_errors_are_reported(api: TestClient) -> None:
    r = api.post("/api/scan", json={"target": "10.0.0.1", "modules": ["ip-intel"]})
    report = r.json()
    assert report["results"][0]["status"] == "error"
    assert "private" in report["results"][0]["error"]
    assert report["summary"]["modules_failed"] == 1


def test_scan_markdown(api: TestClient) -> None:
    r = api.post(
        "/api/scan", json={"target": "a@b.co", "modules": ["ioc-extract"], "format": "md"}
    )
    assert r.headers["content-type"].startswith("text/markdown")
    assert r.text.startswith("# OSINTdeck report")


def test_file_upload(api: TestClient) -> None:
    files = {"file": ("../../evil name.pdf", b"MZ\x00\x00", "application/pdf")}
    r = api.post("/api/file", files=files)
    assert r.status_code == 200
    result = r.json()["results"][0]
    assert result["target"] == "evil_name.pdf"
    assert result["data"]["detected_type"] == "Windows PE executable"


def test_file_upload_size_limit(api: TestClient) -> None:
    files = {"file": ("big.bin", b"\0" * (1024 * 1024 + 10), "application/octet-stream")}
    assert api.post("/api/file", files=files).status_code == 413


def test_rate_limit(api: TestClient) -> None:
    codes = [
        api.post("/api/detect", json={"target": "example.com"}).status_code for _ in range(7)
    ]
    assert codes[:5] == [200] * 5
    assert codes[-1] == 429


def test_safe_filename() -> None:
    assert _safe_filename("../../etc/passwd") == "passwd"
    assert _safe_filename(".hidden") == "hidden"
    assert _safe_filename(None) == "upload.bin"
    assert _safe_filename("a b<c>.txt") == "a_b_c_.txt"


def _results() -> list[ModuleResult]:
    return [
        ModuleResult(
            module="dns",
            target="x.com",
            status="ok",
            findings=[Finding(title="t|1", severity=Severity.HIGH, detail="a|b")],
            data={"k": "v"},
        ),
        ModuleResult(module="tls", target="x.com", status="error", error="timed out"),
    ]


def test_summary_and_reports() -> None:
    results = _results()
    s = summarize(results)
    assert s["findings"]["high"] == 1
    assert s["risk_score"] == 15
    assert s["risk_level"] == "medium"
    assert s["modules_failed"] == 1
    report = build_report("x.com", results)
    assert json.loads(json.dumps(report))["target"] == "x.com"
    md = to_markdown("x.com", results)
    assert "t\\|1" in md and "a\\|b" in md
    assert "_error: timed out_" in md


def test_markdown_without_findings() -> None:
    md = to_markdown("x.com", [ModuleResult(module="dns", target="x.com", status="ok")])
    assert "**Findings:** none" in md
