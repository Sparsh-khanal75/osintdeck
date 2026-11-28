from datetime import UTC, datetime, timedelta

import pytest
import respx
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from httpx import Response

from osintdeck.core import validators
from osintdeck.core.models import Severity
from osintdeck.core.registry import Context, registry
from osintdeck.core.validators import ValidationError
from osintdeck.modules.tls_inspect import _matches, analyse_certificate


def titles(out) -> dict[str, Severity]:
    return {f.title: f.severity for f in out.findings}


@respx.mock
async def test_http_inspect_follows_redirects_and_grades(ctx: Context, public_hosts) -> None:
    respx.get("http://example.com/").mock(
        return_value=Response(301, headers={"Location": "https://www.example.com/"})
    )
    respx.get("https://www.example.com/").mock(
        return_value=Response(
            200,
            headers={
                "Content-Type": "text/html; charset=utf-8",
                "Server": "nginx/1.18.0",
                "X-Powered-By": "PHP/7.4",
                "Set-Cookie": "session=abc; Path=/",
                "cf-ray": "123-AMS",
            },
            text="<html><head><title> Example </title>"
            '<meta name="generator" content="WordPress 6.4"></head>'
            '<body><script src="/wp-content/x.js"></script></body></html>',
        )
    )
    out = await registry.get("http").run("http://example.com/", ctx)
    assert [h["status"] for h in out.data["redirect_chain"]] == [301, 200]
    assert out.data["final_url"] == "https://www.example.com/"
    assert out.data["title"] == "Example"
    assert {"Cloudflare", "WordPress", "nginx", "generator: WordPress 6.4"} <= set(
        out.data["technologies"]
    )
    found = titles(out)
    assert "HSTS missing — first visit can be downgraded" in found
    assert "Server version disclosure" in found
    assert "Cookies missing Secure/HttpOnly" in found
    assert out.data["grade"] in {"D", "F"}


@respx.mock
async def test_http_inspect_hardened_site_scores_a(ctx: Context, public_hosts) -> None:
    respx.get("https://secure.example/").mock(
        return_value=Response(
            200,
            headers={
                "Strict-Transport-Security": "max-age=63072000; includeSubDomains",
                "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "no-referrer",
                "Permissions-Policy": "camera=()",
                "Set-Cookie": "sid=1; Secure; HttpOnly; SameSite=Strict",
            },
            text="<title>ok</title>",
        )
    )
    out = await registry.get("http").run("https://secure.example/", ctx)
    assert out.data["grade"] == "A"
    assert out.data["cookies"][0]["samesite"] == "strict"
    assert not [f for f in out.findings if f.severity is not Severity.INFO]


async def test_http_inspect_refuses_internal_targets(ctx: Context, monkeypatch) -> None:
    async def internal(host: str) -> list[str]:
        return ["127.0.0.1"]

    monkeypatch.setattr(validators, "resolve_host", internal)
    with pytest.raises(ValidationError, match="non-public"):
        await registry.get("http").run("http://localhost.example/", ctx)


@respx.mock
async def test_http_inspect_blocks_redirect_to_internal(ctx: Context, monkeypatch) -> None:
    async def resolve(host: str) -> list[str]:
        return ["10.0.0.5"] if host == "internal.example" else ["93.184.216.34"]

    monkeypatch.setattr(validators, "resolve_host", resolve)
    respx.get("https://public.example/").mock(
        return_value=Response(302, headers={"Location": "http://internal.example/admin"})
    )
    with pytest.raises(ValidationError):
        await registry.get("http").run("https://public.example/", ctx)


def make_cert(
    cn: str, sans: list[str], days: int, *, self_signed: bool = True, bits: int = 2048
) -> bytes:
    key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    issuer = (
        subject if self_signed else x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test CA")])
    )
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=days))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(s) for s in sans]), False)
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.DER)


def test_analyse_certificate_healthy() -> None:
    der = make_cert("example.com", ["example.com", "*.example.com"], 90, self_signed=False)
    out = analyse_certificate(der, "www.example.com")
    assert out.data["issuer"] == "Test CA"
    assert out.data["public_key"] == {"type": "RSA", "bits": 2048}
    assert out.data["days_remaining"] in (89, 90)
    assert not out.findings


def test_analyse_certificate_problems() -> None:
    der = make_cert("old.example", ["old.example"], 5, bits=1024)
    found = titles(analyse_certificate(der, "other.example"))
    assert found["Certificate expires within 14 days"] is Severity.HIGH
    assert found["Self-signed certificate"] is Severity.HIGH
    assert found["Weak RSA key (1024 bits)"] is Severity.MEDIUM
    assert found["Hostname not covered by certificate SANs"] is Severity.HIGH


def test_analyse_certificate_expired() -> None:
    der = make_cert("x.example", ["x.example"], 30, self_signed=False)
    later = datetime.now(UTC) + timedelta(days=60)
    found = titles(analyse_certificate(der, "x.example", now=later))
    assert found["Certificate expired"] is Severity.CRITICAL


def test_wildcard_matching() -> None:
    assert _matches("www.example.com", ["*.example.com"])
    assert not _matches("a.b.example.com", ["*.example.com"])
    assert not _matches("example.com", ["*.example.com"])
    assert _matches("Example.com", ["example.com"])


def test_tls_prepare_accepts_url(settings) -> None:
    assert registry.get("tls").prepare("https://Example.com/login", settings) == "example.com"
