"""IP reputation from AbuseIPDB (requires a free API key)."""

from __future__ import annotations

from osintdeck.config import Settings
from osintdeck.core.http import get_json
from osintdeck.core.models import InputType, Output, Severity
from osintdeck.core.registry import Context, OsintModule, register
from osintdeck.core.validators import normalize_ip

ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"


@register
class AbuseIpdb(OsintModule):
    name = "abuseipdb"
    title = "AbuseIPDB Reputation"
    description = "Community abuse confidence score, report count, ISP and Tor status."
    category = "Threat Intel"
    input_types = (InputType.IP,)
    requires_key = "abuseipdb_api_key"

    def prepare(self, target: str, settings: Settings) -> str:
        return normalize_ip(target, allow_private=settings.allow_private_targets)

    async def run(self, target: str, ctx: Context) -> Output:
        doc = await get_json(
            ctx.client,
            ABUSEIPDB_URL,
            params={"ipAddress": target, "maxAgeInDays": 90},
            headers={"Key": ctx.settings.abuseipdb_api_key or "", "Accept": "application/json"},
        )
        d = doc.get("data", {})
        score = int(d.get("abuseConfidenceScore") or 0)
        out = Output(
            data={
                "ip": target,
                "abuse_confidence": score,
                "total_reports": d.get("totalReports"),
                "distinct_reporters": d.get("numDistinctUsers"),
                "last_reported": d.get("lastReportedAt"),
                "country": d.get("countryCode"),
                "isp": d.get("isp"),
                "usage_type": d.get("usageType"),
                "domain": d.get("domain"),
                "is_tor": d.get("isTor"),
                "whitelisted": d.get("isWhitelisted"),
            }
        )
        if score >= 75:
            out.add(f"Abuse confidence {score}%", Severity.HIGH, "Widely reported as malicious.")
        elif score >= 25:
            out.add(f"Abuse confidence {score}%", Severity.MEDIUM)
        else:
            out.add(f"Abuse confidence {score}%", Severity.INFO)
        if d.get("isTor"):
            out.add("Tor exit node", Severity.MEDIUM)
        return out
