"""Subdomain discovery from Certificate Transparency logs (crt.sh)."""

from __future__ import annotations

from collections import Counter

from osintdeck.config import Settings
from osintdeck.core.http import get_json
from osintdeck.core.models import InputType, Output, Severity
from osintdeck.core.registry import Context, OsintModule, register
from osintdeck.core.validators import normalize_domain

CRTSH_URL = "https://crt.sh/"
SENSITIVE_KEYWORDS = (
    "admin", "dev", "staging", "stage", "test", "uat", "qa", "internal", "vpn",
    "jenkins", "gitlab", "git", "jira", "grafana", "kibana", "backup", "old", "legacy",
)  # fmt: skip


def _labels(subdomain: str, domain: str) -> list[str]:
    prefix = subdomain[: -len(domain)].rstrip(".")
    return [p for p in prefix.replace("-", ".").split(".") if p]


@register
class CertTransparency(OsintModule):
    name = "crtsh"
    title = "Certificate Transparency"
    description = "Discovers subdomains and issuing CAs from public CT logs via crt.sh."
    category = "Domain"
    input_types = (InputType.DOMAIN,)

    def prepare(self, target: str, settings: Settings) -> str:
        return normalize_domain(target)

    async def run(self, target: str, ctx: Context) -> Output:
        entries = await get_json(
            ctx.client,
            CRTSH_URL,
            params={"q": f"%.{target}", "output": "json"},
            timeout=max(ctx.settings.http_timeout, 25.0),
        )
        subdomains: set[str] = set()
        wildcards: set[str] = set()
        issuers: Counter[str] = Counter()
        for entry in entries or []:
            issuers[_issuer_cn(entry.get("issuer_name", ""))] += 1
            for name in str(entry.get("name_value", "")).splitlines():
                name = name.strip().lower()
                if name.startswith("*."):
                    wildcards.add(name)
                    name = name[2:]
                if name == target or name.endswith(f".{target}"):
                    subdomains.add(name)

        ordered = sorted(subdomains)
        interesting = [
            s for s in ordered if any(k in _labels(s, target) for k in SENSITIVE_KEYWORDS)
        ]
        out = Output(
            data={
                "domain": target,
                "certificates": len(entries or []),
                "subdomain_count": len(ordered),
                "subdomains": ordered,
                "wildcards": sorted(wildcards),
                "top_issuers": issuers.most_common(5),
                "interesting": interesting,
            }
        )
        out.add(f"{len(ordered)} unique names found in CT logs", Severity.INFO)
        if interesting:
            out.add(
                f"{len(interesting)} potentially sensitive subdomain(s) exposed",
                Severity.LOW,
                ", ".join(interesting[:10]),
            )
        return out


def _issuer_cn(issuer: str) -> str:
    fields = {}
    for part in issuer.split(","):
        key, _, value = part.strip().partition("=")
        fields.setdefault(key, value)
    return fields.get("CN") or fields.get("O") or issuer or "unknown"
