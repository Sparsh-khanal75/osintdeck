# Writing a module

A module is one Python file in `src/osintdeck/modules/`. It is picked up
automatically by the CLI, the API and the web portal.

```python
"""Example: look up an IP in a hypothetical blocklist API."""

from osintdeck.config import Settings
from osintdeck.core.http import get_json
from osintdeck.core.models import InputType, Output, Severity
from osintdeck.core.registry import Context, OsintModule, register
from osintdeck.core.validators import normalize_ip


@register
class ExampleBlocklist(OsintModule):
    name = "example-blocklist"          # unique, kebab-case; used in CLI/API
    title = "Example Blocklist"         # shown on the portal card
    description = "Checks whether an IP is on the Example blocklist."
    category = "Threat Intel"           # groups cards in the UI
    input_types = (InputType.IP,)
    requires_key = None                 # e.g. "example_api_key" (add it to Settings)

    def prepare(self, target: str, settings: Settings) -> str:
        # Normalise and validate. Raise ValidationError for bad/forbidden input.
        return normalize_ip(target, allow_private=settings.allow_private_targets)

    async def run(self, target: str, ctx: Context) -> Output:
        doc = await get_json(ctx.client, f"https://api.example/ip/{target}", allow_404=True)
        out = Output(data={"ip": target, "listed": bool(doc)})
        if doc:
            out.add("Listed on Example blocklist", Severity.HIGH, doc.get("reason", ""))
        return out
```

## Rules

- **Never raise for "no data".** Return an `Output` with an `info` finding.
  Raise `ValidationError` only for input problems; let `httpx` errors
  propagate — the runner turns them into clean error results.
- **Use the shared client** (`ctx.client`) and `dnsutil` — never create your
  own sessions or resolvers. This keeps timeouts, headers and tests uniform.
- **Contacting the target itself?** Call
  `await assert_public_host(host, allow_private=ctx.settings.allow_private_targets)`
  first (see `http_inspect.py`).
- **Handling secrets?** Set `sensitive = True` and `cacheable = False`.
- **Keep findings actionable.** Title says *what*, detail says *why it matters*.
- **Test it** with `respx` (HTTP) or the `fake_dns` fixture (DNS). No real
  network calls in tests. See `tests/test_http_modules.py` for patterns.
- If the module needs a key, add an optional `str | None` field to
  `Settings`, document it in `.env.example`, and set `requires_key`.
