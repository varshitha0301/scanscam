import ipaddress
import re
from email import policy
from email.parser import Parser
from email.utils import getaddresses

from .analyzers import ContentAnalyzer, HeaderAnalyzer, URLAnalyzer
from .analyzers.url_analyzer import EMAIL_RE, URL_RE, host_for
from .scoring import RiskScorer


header_analyzer = HeaderAnalyzer()
url_analyzer = URLAnalyzer()
content_analyzer = ContentAnalyzer()
risk_scorer = RiskScorer()


def extract_iocs(content):
    urls = list(dict.fromkeys(url.rstrip(".,);]}") for url in URL_RE.findall(content)))
    domains, ips = set(), set()
    for url in urls:
        _, host, _ = host_for(url)
        if not host:
            continue
        try:
            ipaddress.ip_address(host)
            ips.add(host)
        except ValueError:
            if "." in host:
                domains.add(host)
    emails = set(EMAIL_RE.findall(content))
    try:
        message = Parser(policy=policy.default).parsestr(content)
        for _, address in getaddresses(
            message.get_all("From", []) + message.get_all("To", []) + message.get_all("Reply-To", [])
        ):
            if address and "@" in address:
                emails.add(address)
    except Exception:
        pass
    return {
        "domains": sorted(domains),
        "urls": urls,
        "ips": sorted(ips),
        "email_addresses": sorted(emails, key=str.lower),
    }


def defang_ioc(value):
    return re.sub(r"\.", "[.]", value.replace("https:", "hxxps:", 1).replace("http:", "hxxp:", 1))


def subject_for(kind, content):
    if kind == "url":
        return content.strip()[:240]
    try:
        message = Parser(policy=policy.default).parsestr(content)
        subject = str(message.get("Subject", "")).strip()
        if subject:
            return subject[:240]
    except Exception:
        pass
    first_line = next((line.strip() for line in content.splitlines() if line.strip()), "Email analysis")
    return first_line[:240]


def analyze_content(kind, content):
    if kind == "url":
        url_findings = url_analyzer.analyze(content)
        findings = url_findings or [
            url_analyzer.finding(
                "No URL found", "URL", "low", 0,
                "No supported URL was found in the submitted text.",
            )
        ]
    else:
        findings = (
            header_analyzer.analyze(content)
            + url_analyzer.analyze(content)
            + content_analyzer.analyze(content)
        )
    scored = risk_scorer.score(findings)
    return {
        **scored,
        "findings": [finding.to_dict() for finding in findings],
        "iocs": extract_iocs(content),
        "subject": subject_for(kind, content),
    }
