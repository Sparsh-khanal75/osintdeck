"""Input normalisation, type detection and SSRF protection."""

from __future__ import annotations

import asyncio
import ipaddress
import re
import socket
from urllib.parse import urlsplit

from osintdeck.core.models import InputType

DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:(?!-)[a-z0-9-]{1,63}(?<!-)\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$",
    re.IGNORECASE,
)
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+'-]{1,64}@([A-Za-z0-9.-]+)$")
HEX_RE = re.compile(r"^[a-fA-F0-9]+$")
HASH_LENGTHS = {32: "md5", 40: "sha1", 64: "sha256", 128: "sha512"}


class ValidationError(ValueError):
    """Raised when a target is malformed or not allowed."""


def normalize_domain(value: str) -> str:
    """Return a lower-case, IDNA-encoded domain or raise ``ValidationError``.

    Accepts bare domains as well as URLs (the host part is extracted).
    """
    value = value.strip()
    if "://" in value:
        value = urlsplit(value).hostname or ""
    value = value.split("/")[0].rstrip(".").lower()
    if value.startswith("*."):
        value = value[2:]
    try:
        value = value.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValidationError(f"invalid domain: {value!r}") from exc
    if not DOMAIN_RE.match(value):
        raise ValidationError(f"invalid domain: {value!r}")
    return value


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip())
    except ValueError:
        return False
    return True


def normalize_ip(value: str, *, allow_private: bool = False) -> str:
    try:
        ip = ipaddress.ip_address(value.strip())
    except ValueError as exc:
        raise ValidationError(f"invalid IP address: {value!r}") from exc
    if not allow_private and not ip.is_global:
        raise ValidationError(f"{ip} is a private or reserved address")
    return str(ip)


def hash_type(value: str) -> str | None:
    value = value.strip()
    if HEX_RE.match(value):
        return HASH_LENGTHS.get(len(value))
    return None


def normalize_hash(value: str) -> str:
    value = value.strip().lower()
    if hash_type(value) is None:
        raise ValidationError("expected an MD5, SHA-1, SHA-256 or SHA-512 hex digest")
    return value


def normalize_email(value: str) -> str:
    value = value.strip()
    match = EMAIL_RE.match(value)
    if not match:
        raise ValidationError(f"invalid email address: {value!r}")
    local, domain = value.rsplit("@", 1)
    return f"{local}@{normalize_domain(domain)}"


def email_domain(value: str) -> str:
    return normalize_email(value).rsplit("@", 1)[1]


def normalize_url(value: str) -> str:
    value = value.strip()
    if "://" not in value:
        value = f"https://{value}"
    parts = urlsplit(value)
    if parts.scheme not in {"http", "https"}:
        raise ValidationError("only http and https URLs are supported")
    if not parts.hostname:
        raise ValidationError(f"invalid URL: {value!r}")
    host = parts.hostname
    if not is_ip(host):
        normalize_domain(host)
    return value


def detect_type(value: str) -> InputType:
    """Best-effort classification of a free-form target string."""
    value = value.strip()
    if not value:
        return InputType.TEXT
    if re.match(r"^https?://", value, re.IGNORECASE):
        return InputType.URL
    if EMAIL_RE.match(value):
        return InputType.EMAIL
    if is_ip(value):
        return InputType.IP
    if hash_type(value):
        return InputType.HASH
    try:
        normalize_domain(value)
    except ValidationError:
        return InputType.TEXT
    return InputType.DOMAIN


async def resolve_host(host: str) -> list[str]:
    loop = asyncio.get_running_loop()
    try:
        infos = await loop.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValidationError(f"could not resolve {host}") from exc
    return sorted({info[4][0] for info in infos})


async def assert_public_host(host: str, *, allow_private: bool = False) -> list[str]:
    """Resolve ``host`` and refuse it if any address is non-public.

    This guards every outbound request made *to the target itself* (HTTP and
    TLS inspection) against SSRF into internal networks.
    """
    addresses = [host] if is_ip(host) else await resolve_host(host)
    if not allow_private:
        for addr in addresses:
            if not ipaddress.ip_address(addr).is_global:
                raise ValidationError(f"{host} resolves to non-public address {addr}")
    return addresses
