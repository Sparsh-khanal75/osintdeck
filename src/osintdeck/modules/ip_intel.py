"""IP exposure intelligence from Shodan InternetDB (free, keyless) plus reverse DNS."""

from __future__ import annotations

import asyncio

from osintdeck.config import Settings
from osintdeck.core import dnsutil
from osintdeck.core.http import get_json
from osintdeck.core.models import InputType, Output, Severity
from osintdeck.core.registry import Context, OsintModule, register
from osintdeck.core.validators import normalize_ip

INTERNETDB_URL = "https://internetdb.shodan.io"
RISKY_PORTS = {
    21: "FTP", 23: "Telnet", 445: "SMB", 1433: "MSSQL", 2375: "Docker API",
    3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC", 6379: "Redis",
    9200: "Elasticsearch", 11211: "Memcached", 27017: "MongoDB",
}  # fmt: skip
BAD_TAGS = {"malware", "c2", "compromised", "botnet", "scanner", "tor"}


@register
class IpIntel(OsintModule):
    name = "ip-intel"
    title = "IP Exposure"
    description = "Open ports, CPEs, known CVEs and tags from Shodan InternetDB, plus reverse DNS."
    category = "Network"
    input_types = (InputType.IP,)

    def prepare(self, target: str, settings: Settings) -> str:
        return normalize_ip(target, allow_private=settings.allow_private_targets)

    async def run(self, target: str, ctx: Context) -> Output:
        doc, ptr = await asyncio.gather(
            get_json(ctx.client, f"{INTERNETDB_URL}/{target}", allow_404=True),
            dnsutil.reverse(target, ctx.settings.http_timeout),
        )
        doc = doc or {}
        ports = sorted(doc.get("ports", []))
        vulns = sorted(doc.get("vulns", []))
        tags = sorted(doc.get("tags", []))
        out = Output(
            data={
                "ip": target,
                "reverse_dns": ptr,
                "hostnames": doc.get("hostnames", []),
                "ports": ports,
                "cpes": doc.get("cpes", []),
                "vulns": vulns,
                "tags": tags,
                "indexed": bool(doc),
            }
        )
        if not doc:
            out.add("Not indexed by InternetDB", Severity.INFO, "No exposed services observed.")
            return out
        exposed = {p: RISKY_PORTS[p] for p in ports if p in RISKY_PORTS}
        if exposed:
            out.add(
                f"{len(exposed)} high-risk service port(s) exposed",
                Severity.MEDIUM,
                ", ".join(f"{p}/{svc}" for p, svc in exposed.items()),
            )
        if vulns:
            sev = Severity.CRITICAL if len(vulns) >= 10 else Severity.HIGH
            out.add(f"{len(vulns)} known CVE(s) associated", sev, ", ".join(vulns[:10]))
        bad = sorted(BAD_TAGS.intersection(tags))
        if bad:
            out.add("Threat-related tags", Severity.HIGH, ", ".join(bad))
        return out
