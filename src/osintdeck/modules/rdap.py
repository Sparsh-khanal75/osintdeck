"""Registration data (modern WHOIS) via RDAP for domains and IP addresses."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from osintdeck.config import Settings
from osintdeck.core.http import get_json
from osintdeck.core.models import InputType, Output, Severity
from osintdeck.core.registry import Context, OsintModule, register
from osintdeck.core.validators import is_ip, normalize_domain, normalize_ip

RDAP_BOOTSTRAP = "https://rdap.org"


def _parse_date(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def _vcard_name(entity: dict[str, Any]) -> str | None:
    vcard = entity.get("vcardArray")
    if not isinstance(vcard, list) or len(vcard) < 2:
        return None
    for field in vcard[1]:
        if isinstance(field, list) and field and field[0] == "fn":
            return str(field[-1])
    return None


def _entities_by_role(doc: dict[str, Any], role: str) -> list[str]:
    names = []
    for entity in doc.get("entities", []) or []:
        if role in (entity.get("roles") or []):
            names.append(_vcard_name(entity) or entity.get("handle") or "unknown")
    return names


@register
class Rdap(OsintModule):
    name = "rdap"
    title = "RDAP / WHOIS"
    description = "Registrar, registration dates, status and network ownership via RDAP."
    category = "Domain"
    input_types = (InputType.DOMAIN, InputType.IP)

    def prepare(self, target: str, settings: Settings) -> str:
        target = target.strip()
        if is_ip(target):
            return normalize_ip(target, allow_private=settings.allow_private_targets)
        return normalize_domain(target)

    async def run(self, target: str, ctx: Context) -> Output:
        kind = "ip" if is_ip(target) else "domain"
        doc = await get_json(
            ctx.client, f"{RDAP_BOOTSTRAP}/{kind}/{target}", follow_redirects=True
        )
        return self._parse_ip(doc) if kind == "ip" else self._parse_domain(target, doc)

    @staticmethod
    def _parse_domain(domain: str, doc: dict[str, Any]) -> Output:
        events = {e.get("eventAction"): e.get("eventDate") for e in doc.get("events", []) or []}
        created = _parse_date(events.get("registration"))
        expires = _parse_date(events.get("expiration"))
        status = doc.get("status", []) or []
        out = Output(
            data={
                "domain": domain,
                "registrar": (_entities_by_role(doc, "registrar") or [None])[0],
                "registered": events.get("registration"),
                "expires": events.get("expiration"),
                "last_changed": events.get("last changed"),
                "status": status,
                "nameservers": sorted(
                    (ns.get("ldhName") or "").lower() for ns in doc.get("nameservers", []) or []
                ),
                "dnssec": (doc.get("secureDNS") or {}).get("delegationSigned"),
            }
        )
        now = datetime.now(UTC)
        if created:
            age = (now - created).days
            out.data["age_days"] = age
            if age < 30:
                out.add(
                    "Newly registered domain",
                    Severity.HIGH,
                    f"Registered {age} day(s) ago — a common phishing/malware indicator.",
                )
            elif age < 180:
                out.add("Young domain", Severity.LOW, f"Registered {age} days ago.")
        if expires:
            remaining = (expires - now).days
            if remaining < 0:
                out.add("Registration expired", Severity.HIGH, "Domain may be up for grabs.")
            elif remaining < 30:
                out.add("Registration expiring soon", Severity.MEDIUM, f"{remaining} days left.")
        if any("hold" in s.lower() for s in status):
            out.add("Domain on hold", Severity.MEDIUM, "Registry/registrar hold status present.")
        if out.data["dnssec"] is False:
            out.add("DNSSEC not enabled", Severity.LOW)
        return out

    @staticmethod
    def _parse_ip(doc: dict[str, Any]) -> Output:
        cidrs = [
            f"{c.get('v4prefix') or c.get('v6prefix')}/{c.get('length')}"
            for c in doc.get("cidr0_cidrs", []) or []
        ]
        out = Output(
            data={
                "network": doc.get("name"),
                "handle": doc.get("handle"),
                "range": f"{doc.get('startAddress')} - {doc.get('endAddress')}",
                "cidrs": cidrs,
                "country": doc.get("country"),
                "type": doc.get("type"),
                "registrant": (_entities_by_role(doc, "registrant") or [None])[0],
                "abuse_contacts": _entities_by_role(doc, "abuse"),
            }
        )
        out.add(f"Network owner: {out.data['registrant'] or out.data['network']}", Severity.INFO)
        return out
