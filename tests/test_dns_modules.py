import pytest

from osintdeck.core.models import Severity
from osintdeck.core.registry import Context, registry
from osintdeck.core.validators import ValidationError
from osintdeck.modules.email_security import parse_spf, parse_tags


def titles(out) -> dict[str, Severity]:
    return {f.title: f.severity for f in out.findings}


async def test_dns_records_flags_hygiene(ctx: Context, fake_dns) -> None:
    fake_dns(
        {
            ("example.com", "A"): ["93.184.216.34"],
            ("example.com", "NS"): ["ns1.example.net"],
            ("example.com", "TXT"): ["google-site-verification=abc", "v=spf1 -all"],
        }
    )
    out = await registry.get("dns").run("example.com", ctx)
    assert out.data["records"]["A"] == ["93.184.216.34"]
    found = titles(out)
    assert found["Single nameserver"] is Severity.LOW
    assert found["No CAA record"] is Severity.LOW
    assert "No MX records" in found
    assert out.data["saas_verifications"] == ["google-site-verification=abc"]


async def test_dns_records_nxdomain(ctx: Context, fake_dns) -> None:
    fake_dns({}, nxdomain={"nope.example"})
    with pytest.raises(ValidationError, match="NXDOMAIN"):
        await registry.get("dns").run("nope.example", ctx)


def test_parse_spf() -> None:
    spf = parse_spf("v=spf1 include:_spf.google.com include:mail.zendesk.com mx a ~all")
    assert spf["includes"] == ["_spf.google.com", "mail.zendesk.com"]
    assert spf["dns_lookups"] == 4
    assert spf["all"] == "~"
    assert parse_spf("v=spf1 ip4:1.2.3.4 all")["all"] == "+"
    assert parse_spf("v=spf1 ip4:1.2.3.4")["all"] is None


def test_parse_tags() -> None:
    assert parse_tags("v=DMARC1; p=reject; rua=mailto:d@x.com; pct=50") == {
        "v": "DMARC1",
        "p": "reject",
        "rua": "mailto:d@x.com",
        "pct": "50",
    }


async def test_email_security_strong_domain_gets_a(ctx: Context, fake_dns) -> None:
    fake_dns(
        {
            ("good.com", "TXT"): ["v=spf1 include:_spf.google.com -all"],
            ("_dmarc.good.com", "TXT"): ["v=DMARC1; p=reject; rua=mailto:dmarc@good.com"],
            ("google._domainkey.good.com", "TXT"): ["v=DKIM1; k=rsa; p=MIIB"],
            ("_mta-sts.good.com", "TXT"): ["v=STSv1; id=2024"],
            ("_smtp._tls.good.com", "TXT"): ["v=TLSRPTv1; rua=mailto:tls@good.com"],
            ("good.com", "MX"): ["10 aspmx.l.google.com"],
        }
    )
    out = await registry.get("email-security").run("good.com", ctx)
    assert out.data["grade"] == "A"
    assert out.data["score"] == 100
    assert out.data["dkim_selectors_found"] == ["google"]
    assert out.data["mta_sts"] and out.data["tls_rpt"]


async def test_email_security_spoofable_domain_gets_f(ctx: Context, fake_dns) -> None:
    fake_dns({("weak.com", "MX"): ["10 mail.weak.com"]})
    out = await registry.get("email-security").run("weak.com", ctx)
    found = titles(out)
    assert found["No SPF record"] is Severity.HIGH
    assert found["No DMARC record"] is Severity.HIGH
    assert out.data["grade"] == "F"


async def test_email_security_permissive_spf_and_monitor_dmarc(ctx: Context, fake_dns) -> None:
    fake_dns(
        {
            ("lax.com", "TXT"): ["v=spf1 +all"],
            ("_dmarc.lax.com", "TXT"): ["v=DMARC1; p=none; pct=20"],
        }
    )
    out = await registry.get("email-security").run("lax.com", ctx)
    found = titles(out)
    assert found["SPF allows all senders (+all)"] is Severity.CRITICAL
    assert found["DMARC policy is p=none"] is Severity.MEDIUM
    assert "DMARC applies to a subset of mail" in found
    assert "DMARC aggregate reports not collected" in found


async def test_email_security_multiple_spf(ctx: Context, fake_dns) -> None:
    fake_dns({("two.com", "TXT"): ["v=spf1 -all", "v=spf1 ~all"]})
    out = await registry.get("email-security").run("two.com", ctx)
    assert "Multiple SPF records" in titles(out)


def test_email_security_prepare_accepts_email(settings) -> None:
    assert registry.get("email-security").prepare("ceo@Corp.COM", settings) == "corp.com"


async def test_typosquat_reports_live_lookalikes(ctx: Context, fake_dns) -> None:
    fake_dns(
        {
            ("paypa1.com", "A"): ["203.0.113.10"],
            ("paypa1.com", "MX"): ["10 mx.paypa1.com"],
            ("paypal.net", "A"): ["203.0.113.11"],
        }
    )
    out = await registry.get("typosquat").run("paypal.com", ctx)
    live = {x["domain"]: x for x in out.data["registered"]}
    assert set(live) == {"paypa1.com", "paypal.net"}
    assert live["paypa1.com"]["technique"] == "homoglyph"
    assert live["paypal.net"]["technique"] == "tld-swap"
    found = titles(out)
    assert found["1 look-alike domain(s) can send/receive email"] is Severity.HIGH
    assert found["1 look-alike domain(s) resolve"] is Severity.MEDIUM


async def test_ip_intel_reverse_dns_is_used(ctx: Context, fake_dns, monkeypatch) -> None:
    import respx
    from httpx import Response

    fake_dns({("1.1.1.1", "PTR"): ["one.one.one.one"]})
    with respx.mock:
        respx.get("https://internetdb.shodan.io/1.1.1.1").mock(
            return_value=Response(200, json={"ports": [53, 443], "hostnames": [], "vulns": []})
        )
        out = await registry.get("ip-intel").run("1.1.1.1", ctx)
    assert out.data["reverse_dns"] == ["one.one.one.one"]
    assert out.data["ports"] == [53, 443]
