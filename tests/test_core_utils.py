from osintdeck.core.cache import TTLCache
from osintdeck.core.defang import defang, refang
from osintdeck.core.ratelimit import RateLimiter


class Clock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


def test_defang_and_refang_roundtrip() -> None:
    assert defang("http://evil.example.com/a") == "hxxp://evil[.]example[.]com/a"
    assert defang("bad@phish.net") == "bad[@]phish[.]net"
    assert refang("hxxps://evil[.]com") == "https://evil.com"
    assert refang("evil(.)com and a[at]b{.}io") == "evil.com and a@b.io"
    assert refang(defang("https://x.y.z/p")) == "https://x.y.z/p"


def test_cache_expiry_and_lru() -> None:
    clock = Clock()
    cache = TTLCache(ttl=10, maxsize=2, clock=clock)
    cache.set("a", 1)
    cache.set("b", 2)
    assert cache.get("a") == 1  # a becomes most recent
    cache.set("c", 3)  # evicts b
    assert cache.get("b") is None
    assert len(cache) == 2
    clock.now = 11
    assert cache.get("a") is None


def test_cache_disabled_with_zero_ttl() -> None:
    cache = TTLCache(ttl=0)
    cache.set("a", 1)
    assert cache.get("a") is None


def test_rate_limiter_window() -> None:
    clock = Clock()
    limiter = RateLimiter(limit=2, window=60, clock=clock)
    assert limiter.allow("ip")
    assert limiter.allow("ip")
    assert not limiter.allow("ip")
    assert limiter.allow("other")
    assert limiter.retry_after("ip") > 0
    clock.now = 61
    assert limiter.allow("ip")


def test_rate_limiter_disabled() -> None:
    limiter = RateLimiter(limit=0)
    assert all(limiter.allow("x") for _ in range(100))


async def test_dns_lookup_error_when_resolver_missing(monkeypatch) -> None:
    import dns.asyncresolver
    import dns.resolver
    import pytest

    from osintdeck.core import dnsutil

    def broken() -> None:
        raise dns.resolver.NoResolverConfiguration("none")

    monkeypatch.setattr(dns.asyncresolver, "Resolver", broken)
    with pytest.raises(dnsutil.DnsLookupError):
        await dnsutil.resolve("example.com", "A")
    with pytest.raises(dnsutil.DnsLookupError):
        await dnsutil.exists("example.com")
