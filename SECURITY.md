# Security policy

## Reporting a vulnerability

Please **do not open a public issue** for security problems. Use GitHub's
[private vulnerability reporting](https://github.com/Sparsh-khanal75/osintdeck/security/advisories/new)
instead. Include steps to reproduce and the impact you observed.
You can expect an acknowledgement within 72 hours.

## Scope

In scope: SSRF bypasses of `assert_public_host`, XSS in the portal, upload
handling flaws, secrets leaking into results/logs/cache, rate-limit bypass,
container escape paths in the provided Docker setup.

Out of scope: findings that require `OSINTDECK_ALLOW_PRIVATE_TARGETS=true`,
rate limits of third-party data sources, and the DNS-rebinding limitation
documented in [docs/architecture.md](docs/architecture.md).

## Deployment guidance

- The portal has **no authentication**. Bind it to `127.0.0.1` (the default)
  or put it behind an authenticating reverse proxy / VPN.
- Store API keys in `.env` or a secrets manager — never commit them.
- Keep `OSINTDECK_ALLOW_PRIVATE_TARGETS` off outside isolated labs.
