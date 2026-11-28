import pytest

from osintdeck.core import validators
from osintdeck.core.models import InputType
from osintdeck.core.validators import (
    ValidationError,
    assert_public_host,
    detect_type,
    hash_type,
    normalize_domain,
    normalize_email,
    normalize_ip,
    normalize_url,
)


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("example.com", InputType.DOMAIN),
        ("sub.example.co.uk", InputType.DOMAIN),
        ("https://example.com/path", InputType.URL),
        ("HTTP://Example.com", InputType.URL),
        ("user@example.com", InputType.EMAIL),
        ("8.8.8.8", InputType.IP),
        ("2001:4860:4860::8888", InputType.IP),
        ("d41d8cd98f00b204e9800998ecf8427e", InputType.HASH),
        ("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", InputType.HASH),
        ("just some words", InputType.TEXT),
        ("", InputType.TEXT),
    ],
)
def test_detect_type(value: str, expected: InputType) -> None:
    assert detect_type(value) is expected


def test_normalize_domain_strips_scheme_case_and_dot() -> None:
    assert normalize_domain("HTTPS://WWW.Example.COM./login") == "www.example.com"
    assert normalize_domain("*.example.com") == "example.com"


def test_normalize_domain_idna() -> None:
    assert normalize_domain("münchen.de") == "xn--mnchen-3ya.de"


@pytest.mark.parametrize("bad", ["localhost", "-bad.com", "a..b.com", "exa mple.com", "x" * 300])
def test_normalize_domain_rejects(bad: str) -> None:
    with pytest.raises(ValidationError):
        normalize_domain(bad)


def test_normalize_ip_blocks_private_by_default() -> None:
    assert normalize_ip(" 1.1.1.1 ") == "1.1.1.1"
    for private in ("10.0.0.1", "127.0.0.1", "192.168.1.1", "169.254.169.254", "::1"):
        with pytest.raises(ValidationError):
            normalize_ip(private)
    assert normalize_ip("10.0.0.1", allow_private=True) == "10.0.0.1"


def test_hash_type() -> None:
    assert hash_type("a" * 32) == "md5"
    assert hash_type("a" * 40) == "sha1"
    assert hash_type("a" * 64) == "sha256"
    assert hash_type("a" * 128) == "sha512"
    assert hash_type("z" * 32) is None
    assert hash_type("a" * 33) is None


def test_normalize_email() -> None:
    assert normalize_email("Alice@Example.COM") == "Alice@example.com"
    with pytest.raises(ValidationError):
        normalize_email("not-an-email")


def test_normalize_url() -> None:
    assert normalize_url("example.com") == "https://example.com"
    assert normalize_url("http://1.2.3.4/x") == "http://1.2.3.4/x"
    with pytest.raises(ValidationError):
        normalize_url("ftp://example.com")
    with pytest.raises(ValidationError):
        normalize_url("https://")


async def test_assert_public_host_blocks_internal(monkeypatch: pytest.MonkeyPatch) -> None:
    async def resolves_internal(host: str) -> list[str]:
        return ["10.1.2.3"]

    monkeypatch.setattr(validators, "resolve_host", resolves_internal)
    with pytest.raises(ValidationError, match="non-public"):
        await assert_public_host("intranet.example.com")
    assert await assert_public_host("intranet.example.com", allow_private=True) == ["10.1.2.3"]


async def test_assert_public_host_blocks_metadata_ip() -> None:
    with pytest.raises(ValidationError):
        await assert_public_host("169.254.169.254")
