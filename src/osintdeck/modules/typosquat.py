"""Brand protection: generate look-alike domains and find which ones are live."""

from __future__ import annotations

import asyncio
from collections.abc import Iterator

from osintdeck.config import Settings
from osintdeck.core import dnsutil
from osintdeck.core.models import InputType, Output, Severity
from osintdeck.core.registry import Context, OsintModule, register
from osintdeck.core.validators import DOMAIN_RE, normalize_domain

MAX_CANDIDATES = 400
CONCURRENCY = 25
ALT_TLDS = ("com", "net", "org", "co", "io", "info", "biz", "xyz", "online", "site", "app", "shop")
SECOND_LEVEL = {"co", "com", "org", "net", "ac", "gov", "edu"}
HOMOGLYPHS = {
    "a": ["4", "à", "á"], "b": ["d", "lb"], "c": ["e"], "d": ["b", "cl"], "e": ["3", "é"],
    "g": ["q", "9"], "i": ["1", "l", "í"], "l": ["1", "i"], "m": ["rn", "nn"], "n": ["m", "r"],
    "o": ["0", "ó"], "q": ["g"], "s": ["5", "z"], "u": ["v", "ü"], "v": ["u"], "w": ["vv"],
    "z": ["2", "s"],
}  # fmt: skip
QWERTY = ["1234567890-", "qwertyuiop", "asdfghjkl", "zxcvbnm"]


def _neighbours() -> dict[str, set[str]]:
    near: dict[str, set[str]] = {}
    for r, row in enumerate(QWERTY):
        for c, ch in enumerate(row):
            near[ch] = set()
            for dr in (-1, 0, 1):
                rr = r + dr
                if 0 <= rr < len(QWERTY):
                    for dc in (-1, 0, 1):
                        cc = c + dc
                        if (dr or dc) and 0 <= cc < len(QWERTY[rr]):
                            near[ch].add(QWERTY[rr][cc])
    return near


NEIGHBOURS = _neighbours()


def split_domain(domain: str) -> tuple[str, str]:
    """Split into (registrable label, public suffix) with a light ccSLD heuristic."""
    parts = domain.split(".")
    if len(parts) >= 3 and parts[-2] in SECOND_LEVEL and len(parts[-1]) == 2:
        return parts[-3], ".".join(parts[-2:])
    return parts[-2], parts[-1]


def permutations(domain: str) -> dict[str, str]:
    """Return ``{candidate: technique}`` for a domain (original excluded)."""
    label, suffix = split_domain(domain)
    found: dict[str, str] = {}

    def add(candidate_label: str, technique: str, tld: str = suffix) -> None:
        candidate = f"{candidate_label}.{tld}"
        if candidate == domain or candidate in found or not candidate_label:
            return
        try:
            candidate = normalize_domain(candidate)
        except ValueError:
            return
        if DOMAIN_RE.match(candidate) and candidate != domain:
            found.setdefault(candidate, technique)

    for name, gen in _generators(label):
        for value in gen:
            add(value, name)
    for tld in ALT_TLDS:
        if tld != suffix:
            add(label, "tld-swap", tld)
    return found


def _generators(label: str) -> list[tuple[str, Iterator[str]]]:
    n = len(label)
    return [
        ("omission", (label[:i] + label[i + 1 :] for i in range(n))),
        ("repetition", (label[:i] + label[i] + label[i:] for i in range(n))),
        (
            "transposition",
            (label[:i] + label[i + 1] + label[i] + label[i + 2 :] for i in range(n - 1)),
        ),
        (
            "replacement",
            (
                label[:i] + k + label[i + 1 :]
                for i in range(n)
                for k in NEIGHBOURS.get(label[i], ())
            ),
        ),
        (
            "homoglyph",
            (
                label[:i] + g + label[i + 1 :]
                for i in range(n)
                for g in HOMOGLYPHS.get(label[i], [])
            ),
        ),
        ("hyphenation", (label[:i] + "-" + label[i:] for i in range(1, n))),
        (
            "vowel-swap",
            (
                label[:i] + v + label[i + 1 :]
                for i in range(n)
                if label[i] in "aeiou"
                for v in "aeiou"
                if v != label[i]
            ),
        ),
        (
            "bitsquatting",
            (
                label[:i] + chr(ord(label[i]) ^ (1 << b)) + label[i + 1 :]
                for i in range(n)
                for b in range(8)
                if chr(ord(label[i]) ^ (1 << b)).isalnum()
                and chr(ord(label[i]) ^ (1 << b)).isascii()
            ),
        ),
        ("addition", (label + c for c in "abcdefghijklmnopqrstuvwxyz0123456789")),
        (
            "keyword",
            (f"{label}-{k}" for k in ("login", "secure", "support", "verify", "account", "pay")),
        ),
    ]


@register
class Typosquat(OsintModule):
    name = "typosquat"
    title = "Typosquat Hunter"
    description = (
        "Generates look-alike domains (homoglyphs, bitsquats, TLD swaps) and finds live ones."
    )
    category = "Brand"
    input_types = (InputType.DOMAIN,)

    def prepare(self, target: str, settings: Settings) -> str:
        return normalize_domain(target)

    async def run(self, target: str, ctx: Context) -> Output:
        candidates = permutations(target)
        ordered = list(candidates.items())[:MAX_CANDIDATES]
        semaphore = asyncio.Semaphore(CONCURRENCY)
        timeout = min(ctx.settings.http_timeout, 4.0)

        async def probe(domain: str) -> tuple[list[str], list[str]]:
            async with semaphore:
                a = await dnsutil.resolve(domain, "A", timeout)
                mx = await dnsutil.resolve(domain, "MX", timeout) if a else []
                return a, mx

        answers = await asyncio.gather(*(probe(d) for d, _ in ordered))
        live = [
            {"domain": d, "technique": tech, "a": a, "mx": mx}
            for (d, tech), (a, mx) in zip(ordered, answers, strict=True)
            if a
        ]
        mail_ready = [x for x in live if x["mx"]]
        out = Output(
            data={
                "domain": target,
                "generated": len(candidates),
                "checked": len(ordered),
                "registered": live,
            }
        )
        if mail_ready:
            out.add(
                f"{len(mail_ready)} look-alike domain(s) can send/receive email",
                Severity.HIGH,
                ", ".join(x["domain"] for x in mail_ready[:10]),
            )
        web_only = [x for x in live if not x["mx"]]
        if web_only:
            out.add(
                f"{len(web_only)} look-alike domain(s) resolve",
                Severity.MEDIUM,
                ", ".join(x["domain"] for x in web_only[:10]),
            )
        if not live:
            out.add(f"None of {len(ordered)} look-alikes resolve", Severity.INFO)
        return out
