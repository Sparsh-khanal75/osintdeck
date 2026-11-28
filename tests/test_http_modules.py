import hashlib
from datetime import UTC, datetime, timedelta

import respx
from httpx import Response

from osintdeck.core.models import Severity
from osintdeck.core.registry import Context, registry


def titles(out) -> dict[str, Severity]:
    return {f.title: f.severity for f in out.findings}


def iso(days: int) -> str:
    return (datetime.now(UTC) + timedelta(days=days)).isoformat().replace("+00:00", "Z")


@respx.mock
async def test_rdap_domain_new_registration(ctx: Context) -> None:
    respx.get("https://rdap.org/domain/fresh-login.com").mock(
        return_value=Response(
            200,
            json={
                "events": [
                    {"eventAction": "registration", "eventDate": iso(-3)},
                    {"eventAction": "expiration", "eventDate": iso(362)},
                ],
                "status": ["client transfer prohibited"],
                "nameservers": [{"ldhName": "NS1.CHEAPDNS.NET"}],
                "secureDNS": {"delegationSigned": False},
                "entities": [
                    {
                        "roles": ["registrar"],
                        "vcardArray": [
                            "vcard",
                            [
                                ["version", {}, "text", "4.0"],
                                ["fn", {}, "text", "Example Registrar"],
                            ],
                        ],
                    }
                ],
            },
        )
    )
    out = await registry.get("rdap").run("fresh-login.com", ctx)
    assert out.data["registrar"] == "Example Registrar"
    assert out.data["nameservers"] == ["ns1.cheapdns.net"]
    assert out.data["age_days"] in (2, 3)
    found = titles(out)
    assert found["Newly registered domain"] is Severity.HIGH
    assert found["DNSSEC not enabled"] is Severity.LOW


@respx.mock
async def test_rdap_ip(ctx: Context) -> None:
    respx.get("https://rdap.org/ip/8.8.8.8").mock(
        return_value=Response(
            200,
            json={
                "name": "GOGL",
                "handle": "NET-8-8-8-0-2",
                "startAddress": "8.8.8.0",
                "endAddress": "8.8.8.255",
                "cidr0_cidrs": [{"v4prefix": "8.8.8.0", "length": 24}],
                "entities": [
                    {
                        "roles": ["registrant"],
                        "handle": "GOGL",
                        "vcardArray": ["vcard", [["fn", {}, "text", "Google LLC"]]],
                    },
                    {"roles": ["abuse"], "handle": "ABUSE5250-ARIN"},
                ],
            },
        )
    )
    out = await registry.get("rdap").run("8.8.8.8", ctx)
    assert out.data["cidrs"] == ["8.8.8.0/24"]
    assert out.data["registrant"] == "Google LLC"
    assert out.data["abuse_contacts"] == ["ABUSE5250-ARIN"]


@respx.mock
async def test_crtsh_subdomains(ctx: Context) -> None:
    respx.get("https://crt.sh/").mock(
        return_value=Response(
            200,
            json=[
                {
                    "issuer_name": "C=US, O=Let's Encrypt, CN=R3",
                    "name_value": "example.com\nwww.example.com",
                },
                {
                    "issuer_name": "C=US, O=Let's Encrypt, CN=R3",
                    "name_value": "*.dev.example.com\njenkins.example.com",
                },
                {"issuer_name": "CN=Other CA", "name_value": "evil-example.com"},
            ],
        )
    )
    out = await registry.get("crtsh").run("example.com", ctx)
    assert out.data["subdomains"] == [
        "dev.example.com",
        "example.com",
        "jenkins.example.com",
        "www.example.com",
    ]
    assert out.data["wildcards"] == ["*.dev.example.com"]
    assert out.data["top_issuers"][0] == ("R3", 2)
    assert set(out.data["interesting"]) == {"dev.example.com", "jenkins.example.com"}


@respx.mock
async def test_ip_intel_flags_risky_exposure(ctx: Context, fake_dns) -> None:
    fake_dns({})
    respx.get("https://internetdb.shodan.io/203.0.113.5").mock(
        return_value=Response(
            200,
            json={
                "ports": [22, 3389, 6379],
                "vulns": ["CVE-2019-0708"],
                "tags": ["c2"],
                "hostnames": ["box.example"],
                "cpes": [],
            },
        )
    )
    out = await registry.get("ip-intel").run("203.0.113.5", ctx)
    found = titles(out)
    assert found["2 high-risk service port(s) exposed"] is Severity.MEDIUM
    assert found["1 known CVE(s) associated"] is Severity.HIGH
    assert found["Threat-related tags"] is Severity.HIGH


@respx.mock
async def test_ip_intel_not_indexed(ctx: Context, fake_dns) -> None:
    fake_dns({})
    respx.get("https://internetdb.shodan.io/198.51.100.7").mock(
        return_value=Response(404, json={"detail": "No information available"})
    )
    out = await registry.get("ip-intel").run("198.51.100.7", ctx)
    assert out.data["indexed"] is False


@respx.mock
async def test_abuseipdb(ctx: Context) -> None:
    route = respx.get("https://api.abuseipdb.com/api/v2/check").mock(
        return_value=Response(
            200, json={"data": {"abuseConfidenceScore": 100, "totalReports": 900, "isTor": True}}
        )
    )
    out = await registry.get("abuseipdb").run("185.220.101.1", ctx)
    assert route.calls[0].request.headers["Key"] == "abuse-test-key"
    found = titles(out)
    assert found["Abuse confidence 100%"] is Severity.HIGH
    assert "Tor exit node" in found


@respx.mock
async def test_virustotal_file(ctx: Context) -> None:
    sha = "a" * 64
    route = respx.get(f"https://www.virustotal.com/api/v3/files/{sha}").mock(
        return_value=Response(
            200,
            json={
                "data": {
                    "attributes": {
                        "last_analysis_stats": {"malicious": 40, "suspicious": 2, "undetected": 20},
                        "last_analysis_results": {"EngineA": {"category": "malicious"}},
                        "popular_threat_classification": {"suggested_threat_label": "trojan.x"},
                    }
                }
            },
        )
    )
    out = await registry.get("virustotal").run(sha, ctx)
    assert route.calls[0].request.headers["x-apikey"] == "vt-test-key"
    assert out.data["popular_threat_label"] == "trojan.x"
    assert titles(out)["Flagged malicious by 40/62 engines"] is Severity.CRITICAL


@respx.mock
async def test_virustotal_url_and_not_found(ctx: Context) -> None:
    from osintdeck.modules.virustotal import url_id

    url = "https://example.com/"
    respx.get(f"https://www.virustotal.com/api/v3/urls/{url_id(url)}").mock(
        return_value=Response(404)
    )
    out = await registry.get("virustotal").run(url, ctx)
    assert out.data["found"] is False


@respx.mock
async def test_hashlookup_known_and_unknown(ctx: Context) -> None:
    known = "0" * 40
    respx.get(f"https://hashlookup.circl.lu/lookup/sha1/{known}").mock(
        return_value=Response(200, json={"FileName": "kernel32.dll", "hashlookup:trust": 100})
    )
    respx.get(f"https://hashlookup.circl.lu/lookup/md5/{'1' * 32}").mock(return_value=Response(404))
    hit = await registry.get("hashlookup").run(known, ctx)
    miss = await registry.get("hashlookup").run("1" * 32, ctx)
    assert hit.data["file_name"] == "kernel32.dll"
    assert miss.data["known"] is False


@respx.mock
async def test_wayback_sensitive_paths(ctx: Context) -> None:
    respx.get("https://web.archive.org/cdx/search/cdx").mock(
        return_value=Response(
            200,
            json=[
                ["timestamp", "original", "statuscode"],
                ["20150102000000", "https://example.com/", "200"],
                ["20190305000000", "https://example.com/.env", "200"],
                ["20230101000000", "https://example.com/backup.sql", "200"],
            ],
        )
    )
    out = await registry.get("wayback").run("example.com", ctx)
    assert out.data["first_seen"] == "2015-01-02"
    assert out.data["last_seen"] == "2023-01-01"
    assert out.data["by_year"] == {"2015": 1, "2019": 1, "2023": 1}
    assert len(out.data["sensitive_paths"]) == 2
    assert titles(out)["2 archived URL(s) look sensitive"] is Severity.MEDIUM


@respx.mock
async def test_pwned_password_uses_k_anonymity(ctx: Context) -> None:
    password = "password123"
    digest = hashlib.sha1(password.encode(), usedforsecurity=False).hexdigest().upper()
    route = respx.get(f"https://api.pwnedpasswords.com/range/{digest[:5]}").mock(
        return_value=Response(
            200, text=f"0000000000000000000000000000000000A:0\r\n{digest[5:]}:251682"
        )
    )
    out = await registry.get("pwned-password").run(password, ctx)
    request = route.calls[0].request
    assert password not in str(request.url)
    assert digest[5:] not in str(request.url)
    assert request.headers["Add-Padding"] == "true"
    assert out.data["breach_count"] == 251682
    assert out.findings[0].severity is Severity.CRITICAL


@respx.mock
async def test_pwned_password_clean(ctx: Context) -> None:
    respx.get(url__regex=r"https://api\.pwnedpasswords\.com/range/.*").mock(
        return_value=Response(200, text="FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:3")
    )
    out = await registry.get("pwned-password").run("Correct-Horse-Battery-9!", ctx)
    assert out.data["breach_count"] == 0
    assert out.data["strength"]["rating"] == "strong"
