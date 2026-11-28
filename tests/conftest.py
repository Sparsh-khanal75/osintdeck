from __future__ import annotations

from collections.abc import AsyncIterator, Callable

import httpx
import pytest

from osintdeck.config import Settings
from osintdeck.core import dnsutil, validators
from osintdeck.core.registry import Context, registry


@pytest.fixture(autouse=True)
def _discover() -> None:
    registry.discover()


@pytest.fixture
def settings() -> Settings:
    return Settings(
        _env_file=None,
        http_timeout=2.0,
        module_timeout=5.0,
        cache_ttl=60,
        rate_limit_per_minute=1000,
        virustotal_api_key="vt-test-key",
        abuseipdb_api_key="abuse-test-key",
    )


@pytest.fixture
async def client() -> AsyncIterator[httpx.AsyncClient]:
    async with httpx.AsyncClient() as c:
        yield c


@pytest.fixture
def ctx(client: httpx.AsyncClient, settings: Settings) -> Context:
    return Context(client=client, settings=settings)


@pytest.fixture
def fake_dns(monkeypatch: pytest.MonkeyPatch) -> Callable[[dict[tuple[str, str], list[str]]], None]:
    """Replace DNS with a lookup table: ``{(name, rtype): [records]}``."""

    def install(table: dict[tuple[str, str], list[str]], nxdomain: set[str] | None = None) -> None:
        missing = nxdomain or set()

        async def resolve(name: str, rtype: str, timeout: float = 5.0) -> list[str]:
            return list(table.get((name, rtype.upper()), []))

        async def exists(name: str, timeout: float = 5.0) -> bool:
            return name not in missing

        async def reverse(ip: str, timeout: float = 5.0) -> list[str]:
            return list(table.get((ip, "PTR"), []))

        monkeypatch.setattr(dnsutil, "resolve", resolve)
        monkeypatch.setattr(dnsutil, "exists", exists)
        monkeypatch.setattr(dnsutil, "reverse", reverse)

    return install


@pytest.fixture
def public_hosts(monkeypatch: pytest.MonkeyPatch) -> None:
    """Pretend every hostname resolves to a public address (no real DNS in tests)."""

    async def fake_resolve_host(host: str) -> list[str]:
        return ["93.184.216.34"]

    monkeypatch.setattr(validators, "resolve_host", fake_resolve_host)
