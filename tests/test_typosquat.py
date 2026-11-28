from osintdeck.modules.typosquat import permutations, split_domain


def test_split_domain() -> None:
    assert split_domain("paypal.com") == ("paypal", "com")
    assert split_domain("www.bbc.co.uk") == ("bbc", "co.uk")
    assert split_domain("login.example.io") == ("example", "io")


def test_permutations_cover_techniques() -> None:
    perms = permutations("google.com")
    techniques = set(perms.values())
    assert {
        "omission", "repetition", "transposition", "replacement", "homoglyph",
        "hyphenation", "vowel-swap", "bitsquatting", "addition", "keyword", "tld-swap",
    } <= techniques  # fmt: skip
    assert perms["gogle.com"] == "omission"
    assert perms["gooqle.com"] == "homoglyph"
    assert "g0ogle.com" in perms  # first technique to produce a candidate wins
    assert perms["goolge.com"] == "transposition"
    assert perms["google.net"] == "tld-swap"
    assert "google.com" not in perms


def test_permutations_are_valid_ascii_domains() -> None:
    for candidate in permutations("example.org"):
        assert candidate.isascii()
        assert candidate.endswith((".org", ".com", ".net", ".io", ".co", ".info", ".biz",
                                   ".xyz", ".online", ".site", ".app", ".shop"))  # fmt: skip


def test_homoglyphs_are_punycode() -> None:
    perms = permutations("apple.com")
    assert any(p.startswith("xn--") for p in perms)
