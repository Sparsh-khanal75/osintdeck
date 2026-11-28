"""Web surface: redirect chain, security headers grade, cookies and tech fingerprint."""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urljoin, urlsplit

import httpx

from osintdeck.config import Settings
from osintdeck.core.models import InputType, Output, Severity
from osintdeck.core.registry import Context, OsintModule, register
from osintdeck.core.validators import assert_public_host, normalize_url

MAX_REDIRECTS = 10

SECURITY_HEADERS: dict[str, tuple[Severity, str]] = {
    "strict-transport-security": (Severity.MEDIUM, "HSTS missing — first visit can be downgraded"),
    "content-security-policy": (Severity.MEDIUM, "No CSP — XSS impact is not contained"),
    "x-content-type-options": (Severity.LOW, "MIME sniffing not disabled (nosniff)"),
    "x-frame-options": (Severity.LOW, "Clickjacking protection missing"),
    "referrer-policy": (Severity.LOW, "Referrer policy not set"),
    "permissions-policy": (Severity.INFO, "Permissions policy not set"),
}
DISCLOSURE_HEADERS = ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "via")

# (technology, where, regex)
FINGERPRINTS: list[tuple[str, str, str]] = [
    ("Cloudflare", "header", r"^cf-ray$"),
    ("Akamai", "header", r"^x-akamai"),
    ("Fastly", "header", r"^x-fastly|^fastly-"),
    ("AWS CloudFront", "header", r"^x-amz-cf-id$"),
    ("Vercel", "header", r"^x-vercel-id$"),
    ("Netlify", "header", r"^x-nf-request-id$"),
    ("WordPress", "body", r"/wp-content/|/wp-includes/"),
    ("Drupal", "body", r"Drupal\.settings|/sites/default/files/"),
    ("Joomla", "body", r"/media/jui/|Joomla!"),
    ("Shopify", "body", r"cdn\.shopify\.com"),
    ("Wix", "body", r"static\.wixstatic\.com"),
    ("Next.js", "body", r"__NEXT_DATA__|/_next/static/"),
    ("Nuxt", "body", r"__NUXT__|/_nuxt/"),
    ("React", "body", r"data-reactroot|react-dom"),
    ("Angular", "body", r"ng-version="),
    ("Vue.js", "body", r"data-v-[0-9a-f]{8}"),
    ("jQuery", "body", r"jquery[.-]\d|jquery\.min\.js"),
    ("Bootstrap", "body", r"bootstrap(\.min)?\.(css|js)"),
    ("Google Analytics", "body", r"googletagmanager\.com|google-analytics\.com"),
    ("reCAPTCHA", "body", r"google\.com/recaptcha"),
]


def fingerprint(headers: httpx.Headers, body: str) -> list[str]:
    found: list[str] = []
    names = [h.lower() for h in headers]
    for tech, where, pattern in FINGERPRINTS:
        rx = re.compile(pattern, re.IGNORECASE)
        hit = any(rx.search(n) for n in names) if where == "header" else bool(rx.search(body))
        if hit:
            found.append(tech)
    server = headers.get("server", "")
    for name in ("nginx", "Apache", "Microsoft-IIS", "LiteSpeed", "openresty", "Caddy"):
        if name.lower() in server.lower():
            found.append(name)
    gen = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', body, re.I)
    if gen:
        found.append(f"generator: {gen.group(1)[:60]}")
    return sorted(set(found))


def analyse_cookies(headers: httpx.Headers) -> list[dict[str, Any]]:
    cookies = []
    for raw in headers.get_list("set-cookie"):
        name = raw.split("=", 1)[0].strip()
        flags = raw.lower()
        cookies.append(
            {
                "name": name,
                "secure": "secure" in flags,
                "httponly": "httponly" in flags,
                "samesite": (re.search(r"samesite=(\w+)", flags) or [None, None])[1],
            }
        )
    return cookies


@register
class HttpInspect(OsintModule):
    name = "http"
    title = "HTTP Surface"
    description = (
        "Follows redirects, grades security headers, audits cookies and fingerprints tech."
    )
    category = "Web"
    input_types = (InputType.URL,)

    def prepare(self, target: str, settings: Settings) -> str:
        return normalize_url(target)

    async def run(self, target: str, ctx: Context) -> Output:
        chain: list[dict[str, Any]] = []
        url = target
        response: httpx.Response | None = None
        body = b""
        for _ in range(MAX_REDIRECTS + 1):
            host = urlsplit(url).hostname or ""
            await assert_public_host(host, allow_private=ctx.settings.allow_private_targets)
            async with ctx.client.stream("GET", url, headers={"Accept": "text/html,*/*"}) as resp:
                body = b""
                async for chunk in resp.aiter_bytes():
                    body += chunk
                    if len(body) >= ctx.settings.max_body_bytes:
                        break
                response = resp
            chain.append({"url": url, "status": response.status_code})
            location = response.headers.get("location")
            if response.is_redirect and location:
                url = urljoin(url, location)
                continue
            break
        assert response is not None

        headers = response.headers
        text = body.decode(response.encoding or "utf-8", errors="replace")
        title = re.search(r"<title[^>]*>(.*?)</title>", text, re.IGNORECASE | re.DOTALL)
        present = {h: headers.get(h) for h in SECURITY_HEADERS if h in headers}
        out = Output(
            data={
                "final_url": url,
                "status": response.status_code,
                "redirect_chain": chain,
                "title": title.group(1).strip()[:200] if title else None,
                "security_headers": present,
                "disclosure_headers": {h: headers[h] for h in DISCLOSURE_HEADERS if h in headers},
                "cookies": analyse_cookies(headers),
                "technologies": fingerprint(headers, text),
                "content_type": headers.get("content-type"),
            }
        )

        score = 100
        final_https = url.startswith("https://")
        if not final_https:
            score -= 30
            out.add("Final page served over plain HTTP", Severity.HIGH)
        csp = headers.get("content-security-policy", "")
        for header, (severity, message) in SECURITY_HEADERS.items():
            if header in present:
                continue
            if header == "x-frame-options" and "frame-ancestors" in csp:
                continue
            if header == "strict-transport-security" and not final_https:
                continue
            score -= {Severity.MEDIUM: 15, Severity.LOW: 8, Severity.INFO: 3}[severity]
            out.add(message, severity)
        if out.data["disclosure_headers"]:
            score -= 5
            out.add(
                "Server version disclosure",
                Severity.LOW,
                ", ".join(f"{k}: {v}" for k, v in out.data["disclosure_headers"].items()),
            )
        weak = [c["name"] for c in out.data["cookies"] if not (c["secure"] and c["httponly"])]
        if weak:
            score -= 5
            out.add("Cookies missing Secure/HttpOnly", Severity.LOW, ", ".join(weak[:10]))
        if len(chain) > 3:
            out.add(f"Long redirect chain ({len(chain) - 1} hops)", Severity.INFO)

        out.data["score"] = max(0, score)
        out.data["grade"] = _grade(out.data["score"])
        return out


def _grade(score: int) -> str:
    for threshold, grade in ((90, "A"), (75, "B"), (60, "C"), (40, "D")):
        if score >= threshold:
            return grade
    return "F"
