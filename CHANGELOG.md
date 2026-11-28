# Changelog

All notable changes are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project
uses [Semantic Versioning](https://semver.org/).

## [1.0.0] — 2026-11-28

### Added
- Plugin registry with automatic discovery and a concurrent runner with
  validation, caching, per-module timeouts and error isolation.
- 15 modules: DNS, RDAP, certificate transparency, email security grading,
  IP exposure (InternetDB), AbuseIPDB, VirusTotal, CIRCL hashlookup, HTTP
  surface, TLS certificate, Wayback Machine, typosquat hunter, IOC extractor,
  pwned-password (k-anonymity) and static file forensics.
- Web portal with Target / Text / File / Password modes, category filters,
  risk summary and JSON/Markdown export.
- REST API (`/api/scan`, `/api/run`, `/api/file`, `/api/detect`, `/api/modules`)
  with OpenAPI docs at `/api/docs`.
- Typer CLI: `modules`, `run`, `scan`, `extract`, `password`, `defang`,
  `refang`, `serve`.
- SSRF guard on every redirect hop, strict CSP, rate limiting, upload limits.
- Docker image (non-root, healthcheck), hardened compose file, CI with test
  matrix, CodeQL and Dependabot.
