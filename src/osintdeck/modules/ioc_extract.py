"""Offline IOC extraction from free text (reports, emails, logs) with refang/defang."""

from __future__ import annotations

import ipaddress
import re

from osintdeck.config import Settings
from osintdeck.core.defang import defang, refang
from osintdeck.core.models import InputType, Output, Severity
from osintdeck.core.registry import Context, OsintModule, register
from osintdeck.core.validators import ValidationError

MAX_TEXT = 1_000_000

PATTERNS: dict[str, re.Pattern[str]] = {
    "url": re.compile(r"\bhttps?://[^\s<>\"'`]+", re.IGNORECASE),
    "email": re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    "ipv4": re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
    # Loose candidate match; every hit is validated with ``ipaddress`` afterwards.
    "ipv6": re.compile(r"(?<![\w:])[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){2,7}(?![\w:])"),
    "domain": re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b", re.I),
    "sha256": re.compile(r"\b[a-fA-F0-9]{64}\b"),
    "sha1": re.compile(r"\b[a-fA-F0-9]{40}\b"),
    "md5": re.compile(r"\b[a-fA-F0-9]{32}\b"),
    "cve": re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE),
    "mitre_attack": re.compile(r"\bT1\d{3}(?:\.\d{3})?\b"),
    "bitcoin": re.compile(r"\b(?:bc1[a-z0-9]{25,39}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b"),
}
# Things that look like domains but are file names or code.
FALSE_TLDS = {
    "exe", "dll", "bin", "txt", "log", "pdf", "doc", "docx", "xls", "xlsx", "ppt", "zip",
    "rar", "gz", "tar", "png", "jpg", "jpeg", "gif", "svg", "js", "css", "py", "sh", "ps1",
    "bat", "vbs", "json", "xml", "yml", "yaml", "html", "htm", "php", "asp", "aspx", "jsp",
    "tmp", "dat", "ini", "cfg", "conf", "md", "csv", "lnk", "iso", "img", "msi", "sys",
}  # fmt: skip


def extract(text: str) -> dict[str, list[str]]:
    text = refang(text)
    found: dict[str, list[str]] = {}
    for kind, pattern in PATTERNS.items():
        values = dict.fromkeys(m.group(0).rstrip(".,;:)]}") for m in pattern.finditer(text))
        found[kind] = list(values)

    found["ipv4"] = [ip for ip in found["ipv4"] if _valid_ip(ip)]
    found["ipv6"] = [ip for ip in found["ipv6"] if _valid_ip(ip)]
    found["cve"] = sorted({c.upper() for c in found["cve"]})

    email_domains = {e.split("@", 1)[1].lower() for e in found["email"]}
    url_hosts = {u.split("/")[2].split(":")[0].lower() for u in found["url"] if u.count("/") >= 2}
    found["domain"] = sorted(
        {
            d.lower()
            for d in found["domain"]
            if d.rsplit(".", 1)[-1].lower() not in FALSE_TLDS and not _valid_ip(d)
        }
        | url_hosts
        | email_domains
    )
    # Longer hashes contain shorter matches only on word boundaries, so no overlap removal needed.
    return {k: v for k, v in found.items() if v}


def _valid_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


@register
class IocExtract(OsintModule):
    name = "ioc-extract"
    title = "IOC Extractor"
    description = "Pulls IPs, domains, URLs, hashes, CVEs and ATT&CK IDs out of any text, offline."
    category = "Analysis"
    input_types = (InputType.TEXT,)
    cacheable = False

    def prepare(self, target: str, settings: Settings) -> str:
        if not target.strip():
            raise ValidationError("paste some text to extract indicators from")
        if len(target) > MAX_TEXT:
            raise ValidationError("text is larger than 1 MB")
        return target

    async def run(self, target: str, ctx: Context) -> Output:
        iocs = extract(target)
        shareable = {
            k: [defang(v) for v in vals]
            for k, vals in iocs.items()
            if k in {"url", "domain", "ipv4", "ipv6", "email"}
        }
        total = sum(len(v) for v in iocs.values())
        out = Output(
            data={
                "counts": {k: len(v) for k, v in iocs.items()},
                "iocs": iocs,
                "defanged": shareable,
            }
        )
        out.add(f"{total} unique indicator(s) extracted", Severity.INFO)
        return out
