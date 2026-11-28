"""DNS footprint: A/AAAA/MX/NS/TXT/CAA/SOA records with hygiene checks."""

from __future__ import annotations

import asyncio

from osintdeck.config import Settings
from osintdeck.core import dnsutil
from osintdeck.core.models import InputType, Output, Severity
from osintdeck.core.registry import Context, OsintModule, register
from osintdeck.core.validators import ValidationError, normalize_domain

RECORD_TYPES = ("A", "AAAA", "MX", "NS", "TXT", "CAA", "SOA")


@register
class DnsRecords(OsintModule):
    name = "dns"
    title = "DNS Records"
    description = "Enumerates A, AAAA, MX, NS, TXT, CAA and SOA records and flags weak DNS hygiene."
    category = "Domain"
    input_types = (InputType.DOMAIN,)

    def prepare(self, target: str, settings: Settings) -> str:
        return normalize_domain(target)

    async def run(self, target: str, ctx: Context) -> Output:
        timeout = ctx.settings.http_timeout
        if not await dnsutil.exists(target, timeout):
            raise ValidationError(f"{target} does not exist (NXDOMAIN)")

        answers = await asyncio.gather(
            *(dnsutil.resolve(target, rtype, timeout) for rtype in RECORD_TYPES)
        )
        records = dict(zip(RECORD_TYPES, answers, strict=True))
        out = Output(data={"domain": target, "records": records})

        if not records["A"] and not records["AAAA"]:
            out.add("No A/AAAA records", Severity.INFO, "The apex does not resolve to a host.")
        if not records["MX"]:
            out.add("No MX records", Severity.INFO, "The domain does not appear to receive mail.")
        if len(records["NS"]) == 1:
            out.add(
                "Single nameserver",
                Severity.LOW,
                "Only one NS record; a single point of failure for resolution.",
            )
        if not records["CAA"]:
            out.add(
                "No CAA record",
                Severity.LOW,
                "Any certificate authority may issue certificates for this domain.",
            )
        verifications = [t for t in records["TXT"] if "verification" in t.lower()]
        if verifications:
            out.data["saas_verifications"] = verifications
            out.add(
                f"{len(verifications)} SaaS verification token(s) in TXT",
                Severity.INFO,
                "Reveals third-party services the organisation uses.",
            )
        return out
