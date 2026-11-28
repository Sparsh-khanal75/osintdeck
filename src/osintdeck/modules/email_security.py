"""Email authentication posture: SPF, DMARC, DKIM, MTA-STS and TLS-RPT with a grade."""

from __future__ import annotations

import asyncio
import re
from typing import Any

from osintdeck.config import Settings
from osintdeck.core import dnsutil
from osintdeck.core.models import InputType, Output, Severity
from osintdeck.core.registry import Context, OsintModule, register
from osintdeck.core.validators import EMAIL_RE, ValidationError, email_domain, normalize_domain

DKIM_SELECTORS = (
    "default", "google", "selector1", "selector2", "k1", "k2", "mail", "dkim",
    "s1", "s2", "smtp", "mandrill", "mxvault", "zoho", "protonmail",
)  # fmt: skip
SPF_LOOKUP_MECHANISMS = re.compile(r"^(?:[+\-~?])?(include:|a\b|a:|mx\b|mx:|ptr|exists:|redirect=)")


def parse_spf(record: str) -> dict[str, Any]:
    terms = record.split()[1:]
    lookups = sum(1 for t in terms if SPF_LOOKUP_MECHANISMS.match(t.lower()))
    all_term = next((t for t in terms if t.lower().lstrip("+-~?") == "all"), None)
    qualifier = None
    if all_term:
        qualifier = all_term[0] if all_term[0] in "+-~?" else "+"
    return {
        "record": record,
        "includes": [t.split(":", 1)[1] for t in terms if t.lower().startswith("include:")],
        "dns_lookups": lookups,
        "all": qualifier,
    }


def parse_tags(record: str) -> dict[str, str]:
    tags = {}
    for part in record.split(";"):
        key, sep, value = part.strip().partition("=")
        if sep:
            tags[key.strip().lower()] = value.strip()
    return tags


@register
class EmailSecurity(OsintModule):
    name = "email-security"
    title = "Email Security Posture"
    description = (
        "Grades SPF, DMARC, DKIM, MTA-STS and TLS-RPT to show how spoofable a domain is."
    )
    category = "Email"
    input_types = (InputType.DOMAIN, InputType.EMAIL)

    def prepare(self, target: str, settings: Settings) -> str:
        target = target.strip()
        if EMAIL_RE.match(target):
            return email_domain(target)
        return normalize_domain(target)

    async def run(self, target: str, ctx: Context) -> Output:
        t = ctx.settings.http_timeout
        if not await dnsutil.exists(target, t):
            raise ValidationError(f"{target} does not exist (NXDOMAIN)")
        txt, dmarc, mta_sts, tls_rpt, mx = await asyncio.gather(
            dnsutil.resolve(target, "TXT", t),
            dnsutil.resolve(f"_dmarc.{target}", "TXT", t),
            dnsutil.resolve(f"_mta-sts.{target}", "TXT", t),
            dnsutil.resolve(f"_smtp._tls.{target}", "TXT", t),
            dnsutil.resolve(target, "MX", t),
        )
        dkim_hits = await asyncio.gather(
            *(dnsutil.resolve(f"{s}._domainkey.{target}", "TXT", t) for s in DKIM_SELECTORS)
        )
        dkim = [s for s, rec in zip(DKIM_SELECTORS, dkim_hits, strict=True) if rec]

        out = Output(data={"domain": target, "mx": mx})
        score = 100
        score -= self._check_spf(out, [r for r in txt if r.lower().startswith("v=spf1")])
        score -= self._check_dmarc(out, [r for r in dmarc if r.lower().startswith("v=dmarc1")])

        out.data["dkim_selectors_found"] = dkim
        if not dkim:
            score -= 10
            out.add(
                "No DKIM key on common selectors",
                Severity.LOW,
                "DKIM may still exist under a custom selector.",
            )
        out.data["mta_sts"] = bool([r for r in mta_sts if r.lower().startswith("v=stsv1")])
        out.data["tls_rpt"] = bool([r for r in tls_rpt if r.lower().startswith("v=tlsrptv1")])
        if mx and not out.data["mta_sts"]:
            score -= 5
            out.add("MTA-STS not configured", Severity.LOW, "Inbound SMTP TLS can be downgraded.")

        score = max(0, score)
        out.data["score"] = score
        out.data["grade"] = _grade(score)
        return out

    @staticmethod
    def _check_spf(out: Output, records: list[str]) -> int:
        if not records:
            out.data["spf"] = None
            out.add(
                "No SPF record", Severity.HIGH, "Anyone can send mail claiming to be this domain."
            )
            return 30
        if len(records) > 1:
            out.data["spf"] = [parse_spf(r) for r in records]
            out.add("Multiple SPF records", Severity.HIGH, "RFC 7208 permerror — SPF is ignored.")
            return 30
        spf = parse_spf(records[0])
        out.data["spf"] = spf
        penalty = 0
        match spf["all"]:
            case "+":
                out.add("SPF allows all senders (+all)", Severity.CRITICAL)
                penalty += 30
            case "?":
                out.add("SPF neutral (?all)", Severity.MEDIUM, "Provides no protection.")
                penalty += 20
            case "~":
                out.add("SPF soft-fail (~all)", Severity.LOW, "Consider -all once DMARC is set.")
                penalty += 5
            case None:
                out.add("SPF has no 'all' mechanism", Severity.MEDIUM)
                penalty += 15
        if spf["dns_lookups"] > 10:
            out.add(
                "SPF exceeds 10 DNS lookups",
                Severity.MEDIUM,
                f"{spf['dns_lookups']} lookups cause a permerror at receivers.",
            )
            penalty += 10
        return penalty

    @staticmethod
    def _check_dmarc(out: Output, records: list[str]) -> int:
        if not records:
            out.data["dmarc"] = None
            out.add("No DMARC record", Severity.HIGH, "Spoofed mail will not be rejected.")
            return 35
        tags = parse_tags(records[0])
        out.data["dmarc"] = {"record": records[0], **tags}
        penalty = 0
        policy = tags.get("p", "none").lower()
        if policy == "none":
            out.add("DMARC policy is p=none", Severity.MEDIUM, "Monitoring only; no enforcement.")
            penalty += 20
        elif policy == "quarantine":
            out.add("DMARC policy is quarantine", Severity.INFO)
            penalty += 5
        if tags.get("pct", "100") != "100":
            out.add("DMARC applies to a subset of mail", Severity.LOW, f"pct={tags['pct']}")
            penalty += 5
        if "rua" not in tags:
            out.add("DMARC aggregate reports not collected", Severity.LOW, "No rua= tag.")
            penalty += 5
        return penalty


def _grade(score: int) -> str:
    for threshold, grade in ((90, "A"), (75, "B"), (60, "C"), (40, "D")):
        if score >= threshold:
            return grade
    return "F"
