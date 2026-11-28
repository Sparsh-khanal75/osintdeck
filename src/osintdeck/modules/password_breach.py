"""Password exposure check using HIBP Pwned Passwords k-anonymity (password never leaves).

Only the first five hex characters of the SHA-1 hash are sent to the API, with
response padding enabled, so neither the password nor its full hash is disclosed.
"""

from __future__ import annotations

import hashlib
import string

from osintdeck.config import Settings
from osintdeck.core.models import InputType, Output, Severity
from osintdeck.core.registry import Context, OsintModule, register
from osintdeck.core.validators import ValidationError

PWNED_RANGE_URL = "https://api.pwnedpasswords.com/range"


def strength(password: str) -> dict[str, object]:
    classes = sum(
        any(c in group for c in password)
        for group in (string.ascii_lowercase, string.ascii_uppercase, string.digits)
    ) + any(not c.isalnum() for c in password)
    length = len(password)
    if length >= 16 and classes >= 3:
        rating = "strong"
    elif length >= 12 and classes >= 3:
        rating = "good"
    elif length >= 8 and classes >= 2:
        rating = "fair"
    else:
        rating = "weak"
    return {"length": length, "character_classes": classes, "rating": rating}


@register
class PasswordBreach(OsintModule):
    name = "pwned-password"
    title = "Pwned Password Check"
    description = "Checks a password against 900M+ breached passwords via k-anonymity (HIBP)."
    category = "Identity"
    input_types = (InputType.PASSWORD,)
    cacheable = False
    sensitive = True

    def prepare(self, target: str, settings: Settings) -> str:
        if not target:
            raise ValidationError("password is empty")
        return target

    async def run(self, target: str, ctx: Context) -> Output:
        digest = hashlib.sha1(target.encode("utf-8"), usedforsecurity=False).hexdigest().upper()
        prefix, suffix = digest[:5], digest[5:]
        response = await ctx.client.get(
            f"{PWNED_RANGE_URL}/{prefix}", headers={"Add-Padding": "true"}
        )
        response.raise_for_status()
        count = 0
        for line in response.text.splitlines():
            candidate, _, seen = line.partition(":")
            if candidate.strip() == suffix:
                count = int(seen.strip() or 0)
                break

        out = Output(data={"breach_count": count, "strength": strength(target)})
        if count:
            out.add(
                f"Password found in {count:,} breach records",
                Severity.CRITICAL if count > 1000 else Severity.HIGH,
                "Never use this password — it is in attacker wordlists.",
            )
        else:
            out.add("Password not found in known breaches", Severity.INFO)
        if out.data["strength"]["rating"] == "weak":
            out.add("Weak password composition", Severity.MEDIUM, "Use 12+ chars, mixed classes.")
        return out
