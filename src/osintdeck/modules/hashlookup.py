"""Known-file lookup against CIRCL hashlookup (NSRL and other known-good sets)."""

from __future__ import annotations

from osintdeck.config import Settings
from osintdeck.core.http import get_json
from osintdeck.core.models import InputType, Output, Severity
from osintdeck.core.registry import Context, OsintModule, register
from osintdeck.core.validators import ValidationError, hash_type, normalize_hash

HASHLOOKUP_URL = "https://hashlookup.circl.lu/lookup"


@register
class HashLookup(OsintModule):
    name = "hashlookup"
    title = "CIRCL Hashlookup"
    description = "Checks whether a hash belongs to a known file (NSRL, OS packages) — keyless."
    category = "Threat Intel"
    input_types = (InputType.HASH,)

    def prepare(self, target: str, settings: Settings) -> str:
        value = normalize_hash(target)
        if hash_type(value) == "sha512":
            raise ValidationError("hashlookup supports MD5, SHA-1 and SHA-256")
        return value

    async def run(self, target: str, ctx: Context) -> Output:
        algo = hash_type(target)
        doc = await get_json(ctx.client, f"{HASHLOOKUP_URL}/{algo}/{target}", allow_404=True)
        out = Output(data={"hash": target, "algorithm": algo, "known": doc is not None})
        if doc is None:
            out.add(
                "Hash not in known-file databases",
                Severity.INFO,
                "Unknown is not the same as malicious — check reputation sources too.",
            )
            return out
        out.data.update(
            {
                "file_name": doc.get("FileName"),
                "file_size": doc.get("FileSize"),
                "product": doc.get("ProductCode", {}).get("ProductName")
                if isinstance(doc.get("ProductCode"), dict)
                else None,
                "source": doc.get("source"),
                "trust": doc.get("hashlookup:trust"),
                "parents": len(doc.get("parents", []) or []),
            }
        )
        if doc.get("KnownMalicious"):
            out.add("Marked as known malicious", Severity.HIGH, str(doc["KnownMalicious"]))
        else:
            out.add(
                f"Known file: {doc.get('FileName') or 'unnamed'}",
                Severity.INFO,
                f"Trust score {doc.get('hashlookup:trust', 'n/a')}",
            )
        return out
