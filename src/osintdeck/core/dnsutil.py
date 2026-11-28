"""Thin async DNS helper shared by the DNS, email-security and typosquat modules.

Modules call ``dnsutil.resolve`` through the module object (not ``from ... import``)
so tests can monkeypatch a single function.
"""

from __future__ import annotations

import dns.asyncresolver
import dns.exception
import dns.resolver
import dns.reversename

_EMPTY = (
    dns.resolver.NoAnswer,
    dns.resolver.NXDOMAIN,
    dns.resolver.NoNameservers,
    dns.resolver.YXDOMAIN,
    dns.exception.Timeout,
)


async def resolve(name: str, rtype: str, timeout: float = 5.0) -> list[str]:
    """Resolve ``name``/``rtype`` and return records as text; empty list on no answer."""
    resolver = dns.asyncresolver.Resolver()
    resolver.lifetime = timeout
    try:
        answer = await resolver.resolve(name, rtype)
    except _EMPTY:
        return []
    if rtype.upper() == "TXT":
        return [b"".join(r.strings).decode("utf-8", errors="replace") for r in answer]
    return [r.to_text().rstrip(".") for r in answer]


async def exists(name: str, timeout: float = 5.0) -> bool:
    """Return ``False`` only when the name definitively does not exist (NXDOMAIN)."""
    resolver = dns.asyncresolver.Resolver()
    resolver.lifetime = timeout
    try:
        await resolver.resolve(name, "SOA")
    except dns.resolver.NXDOMAIN:
        return False
    except (dns.resolver.NoAnswer, dns.resolver.NoNameservers, dns.exception.Timeout):
        return True
    return True


async def reverse(ip: str, timeout: float = 5.0) -> list[str]:
    return await resolve(dns.reversename.from_address(ip).to_text(), "PTR", timeout)
