import html
import ipaddress
import re
from html.parser import HTMLParser
from urllib.parse import urlparse

from .base import BaseAnalyzer, Finding


BRAND_DOMAINS = (
    "paypal.com", "microsoft.com", "apple.com", "google.com", "amazon.com",
    "facebook.com", "instagram.com", "netflix.com", "adobe.com", "dhl.com",
    "fedex.com", "ups.com", "royalmail.com", "hmrc.gov.uk", "lloydsbank.com",
    "barclays.co.uk", "hsbc.com", "chase.com", "dropbox.com", "linkedin.com",
)
SUSPICIOUS_TLDS = {
    "zip", "xyz", "top", "click", "icu", "work", "support", "country",
    "gq", "tk", "ml", "cf", "rest", "fit", "buzz",
}
SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "cutt.ly", "rebrand.ly",
}
URL_RE = re.compile(r"(?i)\b(?:https?://|hxxps?://|www\.)[^\s<>\"']+")
EMAIL_RE = re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.I)


def levenshtein(left, right):
    previous = list(range(len(right) + 1))
    for i, left_char in enumerate(left, 1):
        current = [i]
        for j, right_char in enumerate(right, 1):
            current.append(min(
                current[-1] + 1,
                previous[j] + 1,
                previous[j - 1] + (left_char != right_char),
            ))
        previous = current
    return previous[-1]


def host_for(url):
    candidate = url.strip().rstrip(".,);]}")
    if candidate.lower().startswith(("hxxp://", "hxxps://")):
        candidate = candidate.replace("hxxps://", "https://", 1).replace("hxxp://", "http://", 1)
    if candidate.lower().startswith("www."):
        candidate = "http://" + candidate
    parsed = urlparse(candidate)
    return candidate, (parsed.hostname or "").lower(), parsed


def registrable_hint(host):
    parts = host.lower().rstrip(".").split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in {
        "co.uk", "org.uk", "gov.uk", "ac.uk", "com.au", "net.au",
        "co.nz", "com.br", "co.jp", "com.sg", "com.cn",
    }:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:]) if len(parts) >= 2 else host.lower()


class LinkTextParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []
        self._href = None
        self._text = []

    def handle_starttag(self, tag, attrs):
        if tag.lower() == "a":
            self._href = dict(attrs).get("href", "")
            self._text = []

    def handle_data(self, data):
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag.lower() == "a" and self._href is not None:
            self.links.append((self._href.strip(), "".join(self._text).strip()))
            self._href = None


class URLAnalyzer(BaseAnalyzer):
    def extract_urls(self, content):
        parser = LinkTextParser()
        try:
            parser.feed(content)
        except Exception:
            pass
        urls = list(URL_RE.findall(content))
        urls.extend(href for href, _ in parser.links if href.lower().startswith(("http://", "https://")))
        if len(content.strip()) < 2048 and "\n" not in content.strip() and " " not in content.strip():
            candidate = content.strip().strip("<>\"'")
            if candidate and "." in candidate and not candidate.lower().startswith(("mailto:", "data:")):
                urls.append(candidate if "://" in candidate or candidate.lower().startswith("www.") else "http://" + candidate)
        return list(dict.fromkeys(url.rstrip(".,);]}") for url in urls))

    def analyze(self, content: str) -> list[Finding]:
        findings = []
        for raw_url in self.extract_urls(content):
            url, host, parsed = host_for(html.unescape(raw_url))
            if not host:
                continue
            display_host = host
            try:
                ipaddress.ip_address(host)
                findings.append(self.finding(
                    "IP address used as host", "URL", "high", 15,
                    f"The link uses the raw IP address {host} instead of a recognisable domain.",
                ))
            except ValueError:
                pass

            domain = registrable_hint(host)
            label = domain.split(".")[0]
            for brand_domain in BRAND_DOMAINS:
                brand = registrable_hint(brand_domain).split(".")[0]
                distance = levenshtein(label, brand)
                if 0 < distance <= 2 and label not in {brand, "www"}:
                    findings.append(self.finding(
                        f"Lookalike domain: {domain}", "URL", "high", 18,
                        f"The domain resembles {brand_domain} but is not the official domain.",
                    ))
                    break

            if "xn--" in host:
                findings.append(self.finding(
                    "Punycode domain", "URL", "high", 12,
                    "The domain contains an encoded international character label that can disguise a lookalike.",
                ))
            tld = host.rsplit(".", 1)[-1]
            if tld in SUSPICIOUS_TLDS:
                findings.append(self.finding(
                    f"Uncommon high-risk TLD: .{tld}", "URL", "medium", 8,
                    f"The .{tld} top-level domain is often used in low-cost disposable campaigns.",
                ))
            if domain in SHORTENERS:
                findings.append(self.finding(
                    "URL shortener", "URL", "medium", 7,
                    "The shortened link hides its final destination from the recipient.",
                ))
            if "@" in url:
                findings.append(self.finding(
                    "At-sign in URL", "URL", "high", 12,
                    "An at-sign can make the part before it look like the destination while the browser uses the host after it.",
                ))
            labels = host.split(".")
            if len(labels) - 2 > 3:
                findings.append(self.finding(
                    "Excessive subdomains", "URL", "medium", 7,
                    f"The host has {len(labels) - 2} subdomain levels, which can obscure its registered domain.",
                ))
            if parsed.scheme.lower() == "http":
                findings.append(self.finding(
                    "Unencrypted HTTP", "URL", "medium", 6,
                    "The link does not use HTTPS, so the connection is not protected by TLS.",
                ))
            if len(url) > 100:
                findings.append(self.finding(
                    "Very long URL", "URL", "low", 4,
                    f"The link is {len(url)} characters long and may conceal tracking or redirect parameters.",
                ))

        parser = LinkTextParser()
        try:
            parser.feed(content)
        except Exception:
            parser.links = []
        for href, text in parser.links:
            _, href_host, _ = host_for(html.unescape(href))
            visible = re.search(r"(?:https?://)?(?:www\.)?([A-Z0-9.-]+\.[A-Z]{2,})", text, re.I)
            if href_host and visible:
                visible_domain = visible.group(1).lower().removeprefix("www.")
                if registrable_hint(visible_domain) != registrable_hint(href_host):
                    findings.append(self.finding(
                        "Visible link text mismatch", "URL", "high", 14,
                        f"The visible link suggests {visible_domain}, but the link actually points to {href_host}.",
                    ))
        return findings
