"""TLS certificate and protocol inspection on port 443."""

from __future__ import annotations

import asyncio
import contextlib
import ssl
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtensionOID, NameOID

from osintdeck.config import Settings
from osintdeck.core.models import InputType, Output, Severity
from osintdeck.core.registry import Context, OsintModule, register
from osintdeck.core.validators import assert_public_host, is_ip, normalize_domain

WEAK_PROTOCOLS = {"SSLv3", "TLSv1", "TLSv1.1"}


def _name(n: x509.Name) -> str:
    cn = n.get_attributes_for_oid(NameOID.COMMON_NAME)
    org = n.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
    return str((cn or org)[0].value) if (cn or org) else n.rfc4514_string()


def analyse_certificate(der: bytes, hostname: str, now: datetime | None = None) -> Output:
    """Parse a DER certificate and produce findings. Pure function — easy to unit test."""
    now = now or datetime.now(UTC)
    cert = x509.load_der_x509_certificate(der)
    try:
        san_ext = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
        sans = san_ext.value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        sans = []
    key = cert.public_key()
    key_info: dict[str, Any] = {"type": type(key).__name__.replace("_", "")}
    if isinstance(key, rsa.RSAPublicKey):
        key_info = {"type": "RSA", "bits": key.key_size}
    elif isinstance(key, ec.EllipticCurvePublicKey):
        key_info = {"type": "EC", "curve": key.curve.name, "bits": key.key_size}

    not_before = cert.not_valid_before_utc
    not_after = cert.not_valid_after_utc
    days_left = (not_after - now).days
    sig_hash = cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else None
    out = Output(
        data={
            "subject": _name(cert.subject),
            "issuer": _name(cert.issuer),
            "sans": sans,
            "serial": format(cert.serial_number, "x"),
            "not_before": not_before.isoformat(),
            "not_after": not_after.isoformat(),
            "days_remaining": days_left,
            "signature_hash": sig_hash,
            "public_key": key_info,
            "sha256_fingerprint": cert.fingerprint(hashes.SHA256()).hex(),
        }
    )
    if now < not_before:
        out.add("Certificate not yet valid", Severity.HIGH)
    if days_left < 0:
        out.add("Certificate expired", Severity.CRITICAL, f"Expired {-days_left} day(s) ago.")
    elif days_left < 14:
        out.add("Certificate expires within 14 days", Severity.HIGH, f"{days_left} days left.")
    elif days_left < 30:
        out.add("Certificate expires within 30 days", Severity.MEDIUM, f"{days_left} days left.")
    if cert.issuer == cert.subject:
        out.add("Self-signed certificate", Severity.HIGH)
    if sig_hash in {"md5", "sha1"}:
        out.add(f"Weak signature hash ({sig_hash})", Severity.MEDIUM)
    if key_info.get("type") == "RSA" and key_info.get("bits", 0) < 2048:
        out.add(f"Weak RSA key ({key_info['bits']} bits)", Severity.MEDIUM)
    if hostname and not is_ip(hostname) and not _matches(hostname, sans):
        out.add("Hostname not covered by certificate SANs", Severity.HIGH)
    return out


def _matches(hostname: str, sans: list[str]) -> bool:
    hostname = hostname.lower()
    for san in sans:
        san = san.lower()
        if san == hostname:
            return True
        if (
            san.startswith("*.")
            and hostname.count(".") == san.count(".")
            and hostname.endswith(san[1:])
        ):
            return True
    return False


async def _handshake(host: str, verify: bool, timeout: float) -> tuple[bytes, str, str]:
    context = ssl.create_default_context()
    if not verify:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    _reader, writer = await asyncio.wait_for(
        asyncio.open_connection(host, 443, ssl=context, server_hostname=host), timeout
    )
    try:
        sslobj = writer.get_extra_info("ssl_object")
        der = sslobj.getpeercert(binary_form=True)
        return der, sslobj.version() or "unknown", (sslobj.cipher() or ("unknown",))[0]
    finally:
        writer.close()
        with contextlib.suppress(ssl.SSLError, ConnectionError):
            await writer.wait_closed()


@register
class TlsInspect(OsintModule):
    name = "tls"
    title = "TLS Certificate"
    description = "Validates the certificate chain, expiry, key strength, SANs and TLS version."
    category = "Web"
    input_types = (InputType.DOMAIN, InputType.URL)

    def prepare(self, target: str, settings: Settings) -> str:
        host = urlsplit(target).hostname if "://" in target else target.strip()
        return normalize_domain(host or "")

    async def run(self, target: str, ctx: Context) -> Output:
        await assert_public_host(target, allow_private=ctx.settings.allow_private_targets)
        timeout = ctx.settings.http_timeout
        verify_error = None
        try:
            der, version, cipher = await _handshake(target, True, timeout)
        except ssl.SSLCertVerificationError as exc:
            verify_error = exc.verify_message or str(exc)
            der, version, cipher = await _handshake(target, False, timeout)

        out = analyse_certificate(der, target)
        out.data.update({"host": target, "protocol": version, "cipher": cipher})
        out.data["chain_valid"] = verify_error is None
        if verify_error:
            out.add("Certificate chain does not validate", Severity.HIGH, verify_error)
        if version in WEAK_PROTOCOLS:
            out.add(f"Deprecated protocol negotiated ({version})", Severity.HIGH)
        if not out.findings:
            out.add(f"Valid certificate from {out.data['issuer']}", Severity.INFO)
        return out
