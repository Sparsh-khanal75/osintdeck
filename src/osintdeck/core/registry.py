"""Plugin system: every OSINT tool is an ``OsintModule`` registered here.

Adding a new tool is a single file in ``osintdeck/modules`` decorated with
``@register``; the CLI, API and web UI pick it up automatically.
"""

from __future__ import annotations

import importlib
import pkgutil
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import ClassVar

import httpx

from osintdeck.config import Settings
from osintdeck.core.models import InputType, ModuleInfo, Output


@dataclass(slots=True)
class Context:
    client: httpx.AsyncClient
    settings: Settings


class OsintModule(ABC):
    name: ClassVar[str]
    title: ClassVar[str]
    description: ClassVar[str]
    category: ClassVar[str]
    input_types: ClassVar[tuple[InputType, ...]]
    requires_key: ClassVar[str | None] = None
    #: Results may be cached by target (disable for files / secrets).
    cacheable: ClassVar[bool] = True
    #: The target is a secret and must never be echoed back or logged.
    sensitive: ClassVar[bool] = False

    def available(self, settings: Settings) -> bool:
        return self.requires_key is None or bool(getattr(settings, self.requires_key, None))

    def info(self, settings: Settings) -> ModuleInfo:
        return ModuleInfo(
            name=self.name,
            title=self.title,
            description=self.description,
            category=self.category,
            input_types=list(self.input_types),
            requires_key=self.requires_key,
            available=self.available(settings),
        )

    def prepare(self, target: str, settings: Settings) -> str:
        """Validate and normalise the raw target. Raise ``ValidationError`` if unusable."""
        return target.strip()

    @abstractmethod
    async def run(self, target: str, ctx: Context) -> Output:
        """Collect intelligence for an already-prepared target."""


class Registry:
    def __init__(self) -> None:
        self._modules: dict[str, OsintModule] = {}
        self._discovered = False

    def register(self, cls: type[OsintModule]) -> type[OsintModule]:
        if cls.name in self._modules:
            raise ValueError(f"duplicate module name: {cls.name}")
        self._modules[cls.name] = cls()
        return cls

    def discover(self, package: str = "osintdeck.modules") -> None:
        """Import every submodule of ``package`` so their ``@register`` calls run."""
        if self._discovered:
            return
        pkg = importlib.import_module(package)
        for info in pkgutil.iter_modules(pkg.__path__):
            if not info.name.startswith("_"):
                importlib.import_module(f"{package}.{info.name}")
        self._discovered = True

    def get(self, name: str) -> OsintModule:
        self.discover()
        try:
            return self._modules[name]
        except KeyError:
            raise KeyError(f"unknown module: {name}") from None

    def all(self) -> list[OsintModule]:
        self.discover()
        return sorted(self._modules.values(), key=lambda m: (m.category, m.name))

    def for_input(self, input_type: InputType) -> list[OsintModule]:
        return [m for m in self.all() if input_type in m.input_types]

    def unregister(self, name: str) -> None:
        self._modules.pop(name, None)


registry = Registry()
register = registry.register
