import pytest

from osintdeck.config import Settings
from osintdeck.core.models import InputType
from osintdeck.core.registry import OsintModule, Registry, registry

EXPECTED = {
    "abuseipdb", "crtsh", "dns", "email-security", "file-forensics", "hashlookup", "http",
    "ioc-extract", "ip-intel", "pwned-password", "rdap", "tls", "typosquat", "virustotal",
    "wayback",
}  # fmt: skip


def test_all_modules_discovered() -> None:
    assert {m.name for m in registry.all()} == EXPECTED


@pytest.mark.parametrize("module", registry.all(), ids=lambda m: m.name)
def test_module_metadata_is_complete(module: OsintModule) -> None:
    assert module.title and module.description and module.category
    assert module.input_types
    assert all(isinstance(t, InputType) for t in module.input_types)
    if module.requires_key:
        assert module.requires_key in Settings.model_fields


def test_availability_depends_on_key() -> None:
    vt = registry.get("virustotal")
    assert not vt.available(Settings(_env_file=None, virustotal_api_key=None))
    assert vt.available(Settings(_env_file=None, virustotal_api_key="k"))
    info = vt.info(Settings(_env_file=None))
    assert info.requires_key == "virustotal_api_key"
    assert info.available is False


def test_for_input() -> None:
    names = {m.name for m in registry.for_input(InputType.HASH)}
    assert names == {"hashlookup", "virustotal"}


def test_duplicate_registration_rejected() -> None:
    reg = Registry()

    class A(OsintModule):
        name = "dup"
        title = description = category = "x"
        input_types = (InputType.TEXT,)

        async def run(self, target, ctx):  # type: ignore[override]
            raise NotImplementedError

    reg.register(A)
    with pytest.raises(ValueError, match="duplicate"):
        reg.register(A)


def test_unknown_module_raises_keyerror() -> None:
    with pytest.raises(KeyError):
        registry.get("does-not-exist")
