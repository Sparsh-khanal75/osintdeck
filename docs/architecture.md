# Architecture

OSINTdeck is a plugin host. The core knows nothing about individual data
sources; each OSINT tool is a self-contained module that the registry
discovers at start-up. The CLI, the REST API and the web portal are thin
front-ends over the same `Runner`.

```
           ┌──────────────┐   ┌──────────────┐   ┌──────────────┐
           │  Web portal  │   │   REST API   │   │     CLI      │
           │ (vanilla JS) │──▶│  (FastAPI)   │   │   (Typer)    │
           └──────────────┘   └──────┬───────┘   └──────┬───────┘
                                     │                  │
                                     ▼                  ▼
                              ┌─────────────────────────────┐
                              │           Runner            │
                              │ validate → cache → timeout  │
                              │ → error isolation → sort    │
                              └──────────────┬──────────────┘
                                             │
                     ┌───────────────────────┼───────────────────────┐
                     ▼                       ▼                       ▼
              ┌─────────────┐        ┌─────────────┐         ┌─────────────┐
              │  Registry   │        │  TTL cache  │         │ httpx pool  │
              │ (discovery) │        │    (LRU)    │         │  + dnsutil  │
              └──────┬──────┘        └─────────────┘         └─────────────┘
                     │
   ┌────────┬────────┼────────┬─────────┬──────────┬───────────┬──────────┐
   ▼        ▼        ▼        ▼         ▼          ▼           ▼          ▼
  dns     rdap    crtsh   email-sec  ip-intel   http/tls   typosquat   files …
```

## Request lifecycle

1. **Detect** — `validators.detect_type` classifies the raw input (domain,
   IP, URL, email, hash, text). The runner picks every *available* module
   that accepts that type; a bare domain also gets the web modules.
2. **Prepare** — each module normalises its own input (IDNA domains,
   lower-case hashes, email → domain, …) and raises `ValidationError` for
   anything it cannot or must not handle (private IPs, oversized files).
3. **Cache** — results are keyed by `module:prepared_target` in an LRU with
   a TTL, so repeated scans and Markdown exports don't re-hit upstream APIs.
   Secrets and files are never cached.
4. **Execute** — modules run concurrently behind a semaphore, each wrapped in
   `asyncio.wait_for`. Upstream HTTP errors, DNS failures, timeouts and crashes
   become `status: "error"` results; one bad module never sinks a scan, and
   stack traces never reach the client.
5. **Summarise** — findings are sorted by severity and rolled up into a
   0–100 risk score (`core/report.py`), exportable as JSON or Markdown.

## Security design

| Concern | Control |
|---|---|
| SSRF from HTTP/TLS inspection | Every hop of a redirect chain is resolved and refused if any address is non-global (`assert_public_host`). Private targets need an explicit opt-in. |
| Secrets in results | Modules flagged `sensitive` have their target replaced by a mask in every result, log and cache key is skipped. |
| Password checks | HIBP k-anonymity: only a 5-char SHA-1 prefix is sent, with response padding. |
| Malicious uploads | Files are read as bytes only (never executed or rendered), streamed to a private temp dir under a sanitised name, size-capped while streaming, and deleted after analysis. |
| XSS in the portal | All DOM is built with `textContent`; a strict CSP (`script-src 'self'`, no inline script/style) is sent on every response. |
| Abuse | Sliding-window rate limit per client on POST endpoints; module timeouts bound worst-case work. |
| Container | Non-root user, read-only root FS, all capabilities dropped, `no-new-privileges`. |

### Known limitation

`assert_public_host` resolves a hostname before the request is sent, and the
HTTP client resolves it again when connecting. A DNS-rebinding attacker who
controls the target's authoritative DNS could return different answers. For
multi-tenant deployments, place OSINTdeck behind an egress proxy that
enforces the same policy at connect time.
