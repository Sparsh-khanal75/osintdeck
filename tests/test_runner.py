import asyncio

import httpx
import pytest

from osintdeck.config import Settings
from osintdeck.core.models import InputType, Output, Severity
from osintdeck.core.registry import Context, OsintModule, Registry
from osintdeck.core.runner import MASK, Runner
from osintdeck.core.validators import ValidationError, normalize_domain


def make_registry() -> Registry:
    reg = Registry()
    reg._discovered = True  # isolate from real modules
    calls = {"n": 0}

    @reg.register
    class Echo(OsintModule):
        name = "echo"
        title = "Echo"
        description = "returns the target"
        category = "Test"
        input_types = (InputType.DOMAIN,)

        def prepare(self, target: str, settings: Settings) -> str:
            return normalize_domain(target)

        async def run(self, target: str, ctx: Context) -> Output:
            calls["n"] += 1
            out = Output(data={"target": target, "calls": calls["n"]})
            out.add("low thing", Severity.LOW)
            out.add("high thing", Severity.HIGH)
            return out

    @reg.register
    class Slow(OsintModule):
        name = "slow"
        title = "Slow"
        description = "sleeps"
        category = "Test"
        input_types = (InputType.DOMAIN,)

        async def run(self, target: str, ctx: Context) -> Output:
            await asyncio.sleep(10)
            return Output()

    @reg.register
    class Boom(OsintModule):
        name = "boom"
        title = "Boom"
        description = "crashes"
        category = "Test"
        input_types = (InputType.IP,)

        async def run(self, target: str, ctx: Context) -> Output:
            raise RuntimeError("secret internal detail")

    @reg.register
    class Upstream(OsintModule):
        name = "upstream"
        title = "Upstream"
        description = "http failure"
        category = "Test"
        input_types = (InputType.IP,)

        async def run(self, target: str, ctx: Context) -> Output:
            request = httpx.Request("GET", "https://api.test")
            raise httpx.HTTPStatusError(
                "bad", request=request, response=httpx.Response(503, request=request)
            )

    @reg.register
    class Keyed(OsintModule):
        name = "keyed"
        title = "Keyed"
        description = "needs key"
        category = "Test"
        input_types = (InputType.DOMAIN,)
        requires_key = "missing_key"

        async def run(self, target: str, ctx: Context) -> Output:
            return Output()

    @reg.register
    class Secret(OsintModule):
        name = "secret"
        title = "Secret"
        description = "sensitive"
        category = "Test"
        input_types = (InputType.PASSWORD,)
        sensitive = True
        cacheable = False

        async def run(self, target: str, ctx: Context) -> Output:
            if target == "bad":
                raise ValidationError("rejected")
            return Output(data={"len": len(target)})

    return reg


@pytest.fixture
def runner(client: httpx.AsyncClient) -> Runner:
    settings = Settings(_env_file=None, module_timeout=0.2, cache_ttl=60)
    return Runner(settings, client, modules=make_registry())


async def test_success_sorts_findings_and_normalises(runner: Runner) -> None:
    result = await runner.run_one("echo", "WWW.Example.com")
    assert result.status == "ok"
    assert result.target == "www.example.com"
    assert [f.severity for f in result.findings] == [Severity.HIGH, Severity.LOW]
    assert result.max_severity is Severity.HIGH


async def test_results_are_cached(runner: Runner) -> None:
    first = await runner.run_one("echo", "example.com")
    second = await runner.run_one("echo", "example.com")
    assert not first.cached
    assert second.cached
    assert second.data["calls"] == first.data["calls"]


async def test_validation_error(runner: Runner) -> None:
    result = await runner.run_one("echo", "not a domain")
    assert result.status == "error"
    assert "invalid domain" in (result.error or "")


async def test_timeout(runner: Runner) -> None:
    result = await runner.run_one("slow", "example.com")
    assert result.status == "error"
    assert result.error == "timed out"


async def test_crash_does_not_leak_details(runner: Runner) -> None:
    result = await runner.run_one("boom", "1.1.1.1")
    assert result.status == "error"
    assert result.error == "internal module error"


async def test_upstream_status_error(runner: Runner) -> None:
    result = await runner.run_one("upstream", "1.1.1.1")
    assert result.error == "upstream returned HTTP 503"


async def test_missing_key_is_skipped(runner: Runner) -> None:
    result = await runner.run_one("keyed", "example.com")
    assert result.status == "skipped"
    assert "OSINTDECK_MISSING_KEY" in (result.error or "")


async def test_unknown_module(runner: Runner) -> None:
    result = await runner.run_one("nope", "example.com")
    assert result.status == "error"
    assert "unknown module" in (result.error or "")


async def test_sensitive_targets_are_masked(runner: Runner) -> None:
    ok = await runner.run_one("secret", "hunter2")
    bad = await runner.run_one("secret", "bad")
    assert ok.target == MASK
    assert bad.target == MASK
    assert "hunter2" not in ok.model_dump_json()


async def test_run_many_deduplicates_and_isolates_failures(runner: Runner) -> None:
    results = await runner.run_many(["echo", "slow", "echo"], "example.com")
    assert [r.module for r in results] == ["echo", "slow"]
    assert [r.status for r in results] == ["ok", "error"]


def test_modules_for_domain_includes_web_modules(client: httpx.AsyncClient) -> None:
    from osintdeck.core.registry import registry

    runner = Runner(Settings(_env_file=None), client)
    names = runner.modules_for("example.com")
    assert {"dns", "rdap", "crtsh", "http", "tls"} <= set(names)
    assert "virustotal" not in names  # no API key configured
    assert runner.modules_for("8.8.8.8") == [
        m.name for m in registry.for_input(InputType.IP) if m.requires_key is None
    ]
