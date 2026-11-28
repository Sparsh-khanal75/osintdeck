<div align="center">

<img src="src/osintdeck/web/static/favicon.svg" width="84" alt="OSINTdeck logo">

# OSINTdeck

**One deck. Every lens.** A modular OSINT portal for SOC analysts, threat hunters and blue teams.

[![CI](https://github.com/Sparsh-khanal75/osintdeck/actions/workflows/ci.yml/badge.svg)](https://github.com/Sparsh-khanal75/osintdeck/actions/workflows/ci.yml)
[![CodeQL](https://github.com/Sparsh-khanal75/osintdeck/actions/workflows/codeql.yml/badge.svg)](https://github.com/Sparsh-khanal75/osintdeck/actions/workflows/codeql.yml)
![Python](https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13-blue)
![Coverage](https://img.shields.io/badge/coverage-90%25-brightgreen)
![License](https://img.shields.io/badge/license-MIT-green)

</div>

Investigating a suspicious domain usually means opening a dozen browser tabs:
WHOIS, DNS, crt.sh, a header checker, Shodan, VirusTotal, the Wayback
Machine… OSINTdeck puts these behind **one search bar**. You pick the kind of
intelligence you want, and it runs the modules concurrently, scores the
findings by severity and gives you a report you can export.

It ships as a **web portal**, a **REST API** and a **CLI**, all running on the
same plugin engine. Adding a new data source means adding one Python file.

## Screenshots

**Portal:** type a target and OSINTdeck detects its type and pre-selects the modules that fit.

![OSINTdeck portal with a domain target and auto-selected modules](docs/screenshots/portal.png)

**Results:** static triage of a sample macro-enabled Word document. The findings are scored by severity and can be exported as JSON or Markdown.

![File forensics results showing VBA macros and remote template injection](docs/screenshots/results.png)

## Features

- **15 OSINT modules** across 9 categories. 13 of them need no API key.
- **Auto-detection**: paste a domain, IP, URL, email or hash and the right modules are pre-selected.
- **Four input modes**: target, free text (IOC extraction), file upload (static forensics) and password (breach check).
- **Risk scoring**: every finding has a severity (info → critical), and each scan gets a 0–100 risk score.
- **Reports**: export as JSON or Markdown from the UI, the API or the CLI.
- **Security built in**: SSRF guard on every redirect hop, strict CSP, rate limiting, upload limits, secret masking and a non-root container.
- **Engineering**: async concurrency, caching, per-module timeouts and error isolation. 126 tests with 90% coverage, CI on 3 Python versions, CodeQL and Dependabot.

## Modules

| Category | Module | What you get |
|---|---|---|
| Domain | `dns` | Full record set; flags missing CAA, single NS, SaaS verification leaks |
| Domain | `rdap` | Registrar, age, expiry, DNSSEC. **Newly-registered domains are flagged** |
| Domain | `crtsh` | Subdomains from Certificate Transparency; highlights `dev`/`staging`/`vpn`/`jenkins` |
| Email | `email-security` | SPF · DMARC · DKIM · MTA-STS · TLS-RPT, with an **A–F spoofability grade** |
| Network | `ip-intel` | Open ports, CVEs, CPEs and tags (Shodan InternetDB), plus reverse DNS |
| Threat Intel | `virustotal`* | Multi-engine verdicts for hashes, domains, IPs and URLs |
| Threat Intel | `abuseipdb`* | Abuse confidence score, report count, Tor exit status |
| Threat Intel | `hashlookup` | Known-good file check (NSRL), to rule out false positives fast |
| Web | `http` | Redirect chain, **security-header grade**, cookie flags, tech fingerprint |
| Web | `tls` | Chain validity, expiry, SANs, key strength, protocol version |
| Web | `wayback` | Archive timeline plus **historically exposed `.env` / `.sql` / backup URLs** |
| Brand | `typosquat` | ~400 look-alike domains (homoglyph, bitsquat, keyboard, TLD swap) and which ones are live or can send mail |
| Analysis | `ioc-extract` | Offline IOC extraction from reports or emails; refangs input and defangs output |
| Identity | `pwned-password` | Breach count via HIBP **k-anonymity**, so the password never leaves the server |
| Forensics | `file-forensics` | Hashes, real type vs. extension, entropy, **EXIF GPS**, PDF JavaScript, **Office macros and remote templates** |

\* Needs a free API key. The module stays disabled until you set the key. See [docs/modules.md](docs/modules.md) for sources and details.

## Quick start

```bash
git clone https://github.com/Sparsh-khanal75/osintdeck && cd osintdeck
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"

osintdeck serve              # → http://127.0.0.1:8000
```

Or with Docker:

```bash
cp .env.example .env         # optional: add API keys
docker compose up --build    # → http://127.0.0.1:8000
```

## CLI

```bash
osintdeck modules                                  # list modules and their status
osintdeck scan example.com                         # every module that fits a domain
osintdeck scan 185.220.101.1 -m ip-intel,rdap      # choose modules
osintdeck run email-security corp.com -f md -o corp-mail.md
osintdeck run file-forensics ./invoice.pdf
osintdeck extract threat-report.txt                # pull IOCs out of a report
cat phish.eml | osintdeck extract - -f json
osintdeck password                                 # prompted, never echoed
osintdeck defang "https://evil.com/login"          # → hxxps://evil[.]com/login
```

## REST API

Interactive docs are at `/api/docs`.

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/api/modules` | List modules and whether each is available |
| `POST` | `/api/detect` | `{target}` → detected type and suggested modules |
| `POST` | `/api/scan` | `{target, modules?, format: json\|md}` → full report |
| `POST` | `/api/run` | `{module, target}` → one module result |
| `POST` | `/api/file` | multipart `file` → forensics result |
| `GET` | `/api/health` | Liveness probe |

```bash
curl -s localhost:8000/api/scan -H 'content-type: application/json' \
  -d '{"target":"example.com","modules":["dns","email-security","tls"]}' | jq .summary
```

## Configuration

All settings come from environment variables or a `.env` file (see [`.env.example`](.env.example)).

| Variable | Default | Description |
|---|---|---|
| `OSINTDECK_VIRUSTOTAL_API_KEY` | – | Enables `virustotal` |
| `OSINTDECK_ABUSEIPDB_API_KEY` | – | Enables `abuseipdb` |
| `OSINTDECK_HTTP_TIMEOUT` | `10` | Per-request timeout (s) |
| `OSINTDECK_MODULE_TIMEOUT` | `30` | Hard limit per module (s) |
| `OSINTDECK_MAX_CONCURRENCY` | `6` | Modules run in parallel |
| `OSINTDECK_CACHE_TTL` | `600` | Result cache lifetime (s) |
| `OSINTDECK_RATE_LIMIT_PER_MINUTE` | `60` | POSTs per client per minute |
| `OSINTDECK_MAX_UPLOAD_MB` | `15` | File-forensics upload cap |
| `OSINTDECK_ALLOW_PRIVATE_TARGETS` | `false` | Allow internal IPs (lab use only) |

## Architecture

```
Web portal ─┐
REST API ───┼──▶ Runner ──▶ Registry ──▶ modules/*.py  (auto-discovered plugins)
CLI ────────┘      │
                   ├─ validation + SSRF guard
                   ├─ TTL/LRU cache
                   ├─ per-module timeout + error isolation
                   └─ severity sort → risk score → JSON / Markdown
```

See [docs/architecture.md](docs/architecture.md) for the request lifecycle and
the security design, and [docs/writing-a-module.md](docs/writing-a-module.md)
to add your own data source.

## Project layout

```
src/osintdeck/
├── cli.py              # Typer CLI
├── config.py           # env-driven settings
├── core/               # models, validators, registry, runner, cache, report …
├── modules/            # one file per OSINT tool
└── web/                # FastAPI app + static portal (HTML/CSS/JS, no CDN)
tests/                  # 126 tests, all network calls mocked
docs/                   # architecture, module reference, plugin guide
```

## Development

```bash
make dev      # install with dev extras
make lint     # ruff check + format check
make test     # pytest
make cov      # coverage report
```

## Responsible use

OSINTdeck is built for **defensive** work: assessing your own organisation's
exposure, triaging alerts, investigating phishing and malicious
infrastructure, and protecting your brand. It deliberately leaves out modules
that profile private individuals. Only investigate assets you are authorised
to assess, and follow each data provider's terms of service.

## License

[MIT](LICENSE) © Sparsh Khanal
