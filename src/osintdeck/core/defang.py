"""Defang / refang indicators so they can be shared without becoming clickable."""

from __future__ import annotations

import re

_REFANG_RULES: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"hxxp(s?)", re.IGNORECASE), r"http\1"),
    (re.compile(r"\[\s*\.\s*\]|\(\s*\.\s*\)|\{\s*\.\s*\}|\[dot\]|\(dot\)", re.IGNORECASE), "."),
    (re.compile(r"\[\s*@\s*\]|\(\s*@\s*\)|\[at\]|\(at\)", re.IGNORECASE), "@"),
    (re.compile(r"\[\s*:\s*\]"), ":"),
    (re.compile(r"\[\s*/\s*\]"), "/"),
]


def defang(value: str) -> str:
    """Make an indicator safe to paste: ``http://a.b`` -> ``hxxp://a[.]b``."""
    value = re.sub(r"^http", "hxxp", value, flags=re.IGNORECASE)
    value = re.sub(r"(?<=\w)\.(?=\w)", "[.]", value)
    return value.replace("@", "[@]")


def refang(value: str) -> str:
    """Reverse common defanging conventions."""
    for pattern, repl in _REFANG_RULES:
        value = pattern.sub(repl, value)
    return value
