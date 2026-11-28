"""Thin async DNS helper shared by the DNS, email-security and typosquat modules.

Modules call ``dnsutil.resolve`` through the module object (not ``from ... import``)
so tests can monkeypatch a single function.
"""

from __future__ import annotations

import dns.asyncresolver
import dns.exception
import dns.resolver
import dns.reversename


class DnsLookupError(RuntimeError):
    """The resolver could not be reached or gave no usable answer at all."""


_EMPTY = (
    dns.resolver.NoAnswer,
    dns.resolver.NXDOMAIN,
    dns.resolver.NoNameservers,
    dns.resolver.YXDOMAIN,
    dns.exception.Timeout,
)


def _resolver(timeout: float) -> dns.asyncresolver.Resolver:
    try:
        resolver = dns.asyncresolver.Resolver()
    except dns.resolver.NoResolverConfiguration as exc:
        raise DnsLookupError("no DNS resolver configured on this host") from exc
    resolver.lifetime = timeout
    return resolver


async def resolve(name: str, rtype: str, timeout: float = 5.0) -> list[str]:
    """Resolve ``name``/``rtype`` and return records as text; empty list on no answer."""
    resolver = _resolver(timeout)
    try:
        answer = await resolver.resolve(name, rtype)
    except _EMPTY:
        return []
    if rtype.upper() == "TXT":
        return [b"".join(r.strings).decode("utf-8", errors="replace") for r in answer]
    return [r.to_text().rstrip(".") for r in answer]


async def exists(name: str, timeout: float = 5.0) -> bool:
    """Return ``False`` when the name does not exist (NXDOMAIN).

    Raises ``DnsLookupError`` when resolution itself fails, so callers never
    mistake a broken resolver for "no records" (which would produce false
    findings such as "No SPF record").
    """
    resolver = _resolver(timeout)
    try:
        await resolver.resolve(name, "SOA")
    except dns.resolver.NXDOMAIN:
        return False
    except dns.resolver.NoAnswer:
        return True
    except (dns.resolver.NoNameservers, dns.exception.Timeout) as exc:
        raise DnsLookupError(f"DNS resolution failed for {name}") from exc
    return True


async def reverse(ip: str, timeout: float = 5.0) -> list[str]:
    return await resolve(dns.reversename.from_address(ip).to_text(), "PTR", timeout)
