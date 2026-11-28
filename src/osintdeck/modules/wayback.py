"""Historical footprint from the Internet Archive: capture timeline and archived sensitive paths."""

from __future__ import annotations

import re
from collections import Counter

from osintdeck.config import Settings
from osintdeck.core.http import get_json
from osintdeck.core.models import InputType, Output, Severity
from osintdeck.core.registry import Context, OsintModule, register
from osintdeck.core.validators import normalize_domain

CDX_URL = "https://web.archive.org/cdx/search/cdx"
CDX_LIMIT = 5000
SENSITIVE_PATH = re.compile(
    r"(\.env|\.git/|\.svn/|\.sql|\.bak|\.backup|\.old|\.zip|\.tar|\.gz|\.config|\.ini|\.log"
    r"|wp-config|phpinfo|/admin|/login|/swagger|/graphql|/api/|/debug|/actuator)",
    re.IGNORECASE,
)


@register
class Wayback(OsintModule):
    name = "wayback"
    title = "Wayback Machine"
    description = "Archive timeline and historically exposed sensitive paths (backups, configs)."
    category = "Web"
    input_types = (InputType.DOMAIN,)

    def prepare(self, target: str, settings: Settings) -> str:
        return normalize_domain(target)

    async def run(self, target: str, ctx: Context) -> Output:
        rows = await get_json(
            ctx.client,
            CDX_URL,
            params={
                "url": f"{target}/*",
                "output": "json",
                "fl": "timestamp,original,statuscode",
                "collapse": "urlkey",
                "limit": str(CDX_LIMIT),
            },
            follow_redirects=True,
            timeout=max(ctx.settings.http_timeout, 30.0),
        )
        rows = (rows or [])[1:]  # first row is the header
        out = Output(data={"domain": target, "unique_urls": len(rows), "truncated": False})
        if not rows:
            out.add("No archived captures", Severity.INFO)
            return out

        out.data["truncated"] = len(rows) >= CDX_LIMIT
        timestamps = sorted(r[0] for r in rows if r and r[0])
        years = Counter(ts[:4] for ts in timestamps)
        sensitive = sorted({r[1] for r in rows if len(r) > 1 and SENSITIVE_PATH.search(r[1])})
        out.data.update(
            {
                "first_seen": _fmt(timestamps[0]),
                "last_seen": _fmt(timestamps[-1]),
                "by_year": dict(sorted(years.items())),
                "sensitive_paths": sensitive[:200],
            }
        )
        out.add(
            f"{len(rows)} unique archived URLs since {timestamps[0][:4]}",
            Severity.INFO,
        )
        if sensitive:
            out.add(
                f"{len(sensitive)} archived URL(s) look sensitive",
                Severity.MEDIUM,
                "Backups, configs or admin/API endpoints were once public: " + ", ".join(
                    sensitive[:5]
                ),
            )
        return out


def _fmt(ts: str) -> str:
    return f"{ts[0:4]}-{ts[4:6]}-{ts[6:8]}" if len(ts) >= 8 else ts
