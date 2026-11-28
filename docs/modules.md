# Module reference

| Module | Category | Input | Source | Key | What it tells you |
|---|---|---|---|---|---|
| `dns` | Domain | domain | DNS | – | A/AAAA/MX/NS/TXT/CAA/SOA records; flags single NS, missing CAA, SaaS verification tokens |
| `rdap` | Domain | domain, IP | [rdap.org](https://rdap.org) | – | Registrar, creation/expiry, status, DNSSEC; network owner and abuse contacts for IPs. Newly-registered domains are flagged **high** |
| `crtsh` | Domain | domain | [crt.sh](https://crt.sh) | – | Subdomains and issuers from Certificate Transparency; highlights `dev`, `staging`, `vpn`, `jenkins`… |
| `email-security` | Email | domain, email | DNS | – | SPF / DMARC / DKIM / MTA-STS / TLS-RPT with an A–F spoofability grade |
| `ip-intel` | Network | IP | [Shodan InternetDB](https://internetdb.shodan.io) | – | Open ports, CPEs, CVEs, tags, reverse DNS; flags RDP/SMB/Redis/Mongo exposure |
| `abuseipdb` | Threat Intel | IP | [AbuseIPDB](https://www.abuseipdb.com) | `OSINTDECK_ABUSEIPDB_API_KEY` | Abuse confidence, report count, ISP, Tor exit |
| `virustotal` | Threat Intel | hash, domain, IP, URL | [VirusTotal](https://www.virustotal.com) | `OSINTDECK_VIRUSTOTAL_API_KEY` | Engine verdicts, reputation, threat label |
| `hashlookup` | Threat Intel | hash | [CIRCL hashlookup](https://hashlookup.circl.lu) | – | Whether a hash is a known file (NSRL etc.) — great for ruling out false positives |
| `http` | Web | URL (or domain) | target | – | Redirect chain, security-header grade, cookie flags, version disclosure, tech fingerprint |
| `tls` | Web | domain, URL | target | – | Chain validity, expiry, SAN coverage, key size, signature hash, negotiated protocol |
| `wayback` | Web | domain | [Internet Archive CDX](https://web.archive.org) | – | First/last capture, yearly activity, archived `.env`/`.sql`/backup/admin URLs |
| `typosquat` | Brand | domain | DNS | – | ~400 look-alikes (homoglyph, bitsquat, keyboard, TLD swap…) and which are live / mail-capable |
| `ioc-extract` | Analysis | text | offline | – | IPs, domains, URLs, emails, hashes, CVEs, ATT&CK IDs, BTC wallets; refangs input and defangs output |
| `pwned-password` | Identity | password | [Pwned Passwords](https://haveibeenpwned.com/Passwords) | – | Breach count via k-anonymity plus a composition rating |
| `file-forensics` | Forensics | file | offline | – | Hashes, true type vs extension, entropy, EXIF/GPS, PDF JavaScript/OpenAction, Office macros and remote templates, embedded IOCs |

## Severity scale

| Severity | Meaning | Risk weight |
|---|---|---|
| info | Context, no action needed | 0 |
| low | Hardening opportunity | 2 |
| medium | Weakness worth fixing | 6 |
| high | Likely exploitable / strong threat signal | 15 |
| critical | Immediate action | 30 |

The scan risk score is the sum of weights, capped at 100
(`low` < 15 ≤ `medium` < 35 ≤ `high` < 60 ≤ `critical`).

## Rate limits and terms

Keyless sources are free community services. Keep scans proportionate,
respect each provider's terms of use, and add an API key where a provider
offers one. Cached results (default 10 minutes) avoid duplicate requests.
