"""Multi-engine verdicts from VirusTotal for hashes, domains, IPs and URLs (API key)."""

from __future__ import annotations

import base64

from osintdeck.config import Settings
from osintdeck.core.http import get_json
from osintdeck.core.models import InputType, Output, Severity
from osintdeck.core.registry import Context, OsintModule, register
from osintdeck.core.validators import (
    ValidationError,
    detect_type,
    normalize_domain,
    normalize_hash,
    normalize_ip,
    normalize_url,
)

VT_API = "https://www.virustotal.com/api/v3"


def url_id(url: str) -> str:
    return base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")


@register
class VirusTotal(OsintModule):
    name = "virustotal"
    title = "VirusTotal"
    description = "Engine verdicts, reputation and tags for a hash, domain, IP or URL."
    category = "Threat Intel"
    input_types = (InputType.HASH, InputType.DOMAIN, InputType.IP, InputType.URL)
    requires_key = "virustotal_api_key"

    def prepare(self, target: str, settings: Settings) -> str:
        kind = detect_type(target)
        match kind:
            case InputType.HASH:
                return normalize_hash(target)
            case InputType.IP:
                return normalize_ip(target, allow_private=settings.allow_private_targets)
            case InputType.URL:
                return normalize_url(target)
            case InputType.DOMAIN:
                return normalize_domain(target)
        raise ValidationError("VirusTotal accepts a hash, domain, IP or URL")

    async def run(self, target: str, ctx: Context) -> Output:
        kind = detect_type(target)
        path = {
            InputType.HASH: f"files/{target}",
            InputType.IP: f"ip_addresses/{target}",
            InputType.URL: f"urls/{url_id(target)}",
            InputType.DOMAIN: f"domains/{target}",
        }[kind]
        doc = await get_json(
            ctx.client,
            f"{VT_API}/{path}",
            allow_404=True,
            headers={"x-apikey": ctx.settings.virustotal_api_key or ""},
        )
        out = Output(data={"target": target, "type": kind.value, "found": doc is not None})
        if doc is None:
            out.add("Not seen by VirusTotal", Severity.INFO)
            return out

        attrs = doc.get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        malicious = int(stats.get("malicious", 0))
        suspicious = int(stats.get("suspicious", 0))
        engines = sum(int(v) for v in stats.values()) or 0
        flagged = sorted(
            name
            for name, r in (attrs.get("last_analysis_results") or {}).items()
            if r.get("category") == "malicious"
        )
        out.data.update(
            {
                "stats": stats,
                "reputation": attrs.get("reputation"),
                "tags": attrs.get("tags", []),
                "flagged_by": flagged[:25],
                "meaningful_name": attrs.get("meaningful_name"),
                "type_description": attrs.get("type_description"),
                "popular_threat_label": (attrs.get("popular_threat_classification") or {}).get(
                    "suggested_threat_label"
                ),
            }
        )
        ratio = f"{malicious}/{engines}"
        if malicious >= 5:
            out.add(f"Flagged malicious by {ratio} engines", Severity.CRITICAL)
        elif malicious >= 1:
            out.add(f"Flagged malicious by {ratio} engines", Severity.HIGH)
        elif suspicious:
            out.add(f"{suspicious} engine(s) report suspicious", Severity.MEDIUM)
        else:
            out.add(f"Clean across {engines} engines", Severity.INFO)
        return out
