from app.analyzers.url_analyzer import URLAnalyzer, levenshtein
from app.service import defang_ioc


def analyze(content):
    return URLAnalyzer().analyze(content)


def indicators(findings):
    return [item.indicator for item in findings]


def test_extracts_http_links_from_message():
    assert URLAnalyzer().extract_urls("Open https://example.com/path") == ["https://example.com/path"]


def test_accepts_bare_domain_in_url_mode():
    assert "http://example.com" in URLAnalyzer().extract_urls("example.com")


def test_flags_ip_address_as_host():
    assert "IP address used as host" in indicators(analyze("http://192.0.2.4/login"))


def test_flags_paypal_lookalike():
    assert any("Lookalike domain" in value for value in indicators(analyze("https://paypa1.com/login")))


def test_does_not_flag_official_paypal_domain():
    assert not any("Lookalike domain" in value for value in indicators(analyze("https://paypal.com/login")))


def test_levenshtein_implementation():
    assert levenshtein("paypa1", "paypal") == 1
    assert levenshtein("paypal", "paypal") == 0


def test_flags_punycode_domain():
    assert "Punycode domain" in indicators(analyze("https://xn--pple-43d.com"))


def test_flags_suspicious_tld():
    assert any("TLD" in value for value in indicators(analyze("https://secure-login.xyz")))


def test_flags_shortener():
    assert "URL shortener" in indicators(analyze("https://bit.ly/abc123"))


def test_flags_at_sign():
    assert "At-sign in URL" in indicators(analyze("https://paypal.com@evil.example/login"))


def test_flags_excessive_subdomains():
    assert "Excessive subdomains" in indicators(analyze("http://a.b.c.d.evil.example/login"))


def test_flags_http_and_long_url():
    long_url = "http://example.com/" + "a" * 110
    found = indicators(analyze(long_url))
    assert "Unencrypted HTTP" in found
    assert "Very long URL" in found


def test_flags_visible_href_mismatch():
    html = '<a href="https://evil.example/login">https://paypal.com</a>'
    assert "Visible link text mismatch" in indicators(analyze(html))


def test_defangs_url_for_safe_display():
    assert defang_ioc("https://example.com/path") == "hxxps://example[.]com/path"
