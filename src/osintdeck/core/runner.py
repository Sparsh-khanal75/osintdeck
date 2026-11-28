"""Executes modules with validation, timeouts, caching and error isolation."""

from __future__ import annotations

import asyncio
import logging
import time

import httpx

from osintdeck.config import Settings
from osintdeck.core.cache import TTLCache
from osintdeck.core.dnsutil import DnsLookupError
from osintdeck.core.models import InputType, ModuleResult
from osintdeck.core.registry import Context, Registry, registry
from osintdeck.core.validators import ValidationError, detect_type

log = logging.getLogger("osintdeck.runner")

MASK = "********"


class Runner:
    def __init__(
        self,
        settings: Settings,
        client: httpx.AsyncClient,
        cache: TTLCache | None = None,
        modules: Registry = registry,
    ) -> None:
        self.settings = settings
        self.ctx = Context(client=client, settings=settings)
        self.cache = (
            cache if cache is not None else TTLCache(settings.cache_ttl, settings.cache_size)
        )
        self.registry = modules

    def modules_for(self, target: str) -> list[str]:
        """Names of available modules that accept the detected type of ``target``."""
        input_type = detect_type(target)
        names = [m.name for m in self.registry.for_input(input_type) if m.available(self.settings)]
        # A bare domain is also a valid web target.
        if input_type is InputType.DOMAIN:
            names += [
                m.name
                for m in self.registry.for_input(InputType.URL)
                if m.available(self.settings) and m.name not in names
            ]
        return names

    async def run_one(self, name: str, target: str) -> ModuleResult:
        try:
            module = self.registry.get(name)
        except KeyError as exc:
            return ModuleResult(module=name, target=target, status="error", error=str(exc.args[0]))

        shown = MASK if module.sensitive else target.strip()
        if not module.available(self.settings):
            env = f"OSINTDECK_{(module.requires_key or '').upper()}"
            return ModuleResult(
                module=name, target=shown, status="skipped", error=f"requires {env} to be set"
            )

        try:
            prepared = module.prepare(target, self.settings)
        except ValidationError as exc:
            return ModuleResult(module=name, target=shown, status="error", error=str(exc))
        if not module.sensitive:
            shown = prepared

        key = f"{name}:{prepared}"
        if module.cacheable:
            hit = self.cache.get(key)
            if hit is not None:
                return hit.model_copy(update={"cached": True})

        started = time.perf_counter()
        try:
            output = await asyncio.wait_for(
                module.run(prepared, self.ctx), timeout=self.settings.module_timeout
            )
        except TimeoutError:
            result = self._error(name, shown, started, "timed out")
        except (ValidationError, DnsLookupError) as exc:
            result = self._error(name, shown, started, str(exc))
        except httpx.HTTPStatusError as exc:
            result = self._error(
                name, shown, started, f"upstream returned HTTP {exc.response.status_code}"
            )
        except httpx.HTTPError as exc:
            result = self._error(name, shown, started, f"upstream error: {type(exc).__name__}")
        except Exception:
            log.exception("module %s crashed", name)
            result = self._error(name, shown, started, "internal module error")
        else:
            result = ModuleResult(
                module=name,
                target=shown,
                status="ok",
                data=output.data,
                findings=sorted(output.findings, key=lambda f: -f.severity.rank),
                duration_ms=self._elapsed(started),
            )
            if module.cacheable:
                self.cache.set(key, result)
        return result

    async def run_many(self, names: list[str], target: str) -> list[ModuleResult]:
        semaphore = asyncio.Semaphore(max(1, self.settings.max_concurrency))

        async def guarded(name: str) -> ModuleResult:
            async with semaphore:
                return await self.run_one(name, target)

        return list(await asyncio.gather(*(guarded(n) for n in dict.fromkeys(names))))

    async def scan(self, target: str, names: list[str] | None = None) -> list[ModuleResult]:
        return await self.run_many(names or self.modules_for(target), target)

    @staticmethod
    def _elapsed(started: float) -> int:
        return int((time.perf_counter() - started) * 1000)

    def _error(self, name: str, target: str, started: float, message: str) -> ModuleResult:
        return ModuleResult(
            module=name,
            target=target,
            status="error",
            error=message,
            duration_ms=self._elapsed(started),
        )
