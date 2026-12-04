import re
from email import policy
from email.parser import Parser
from email.utils import parseaddr

from .base import BaseAnalyzer, Finding


BRANDS = {
    "paypal": {"paypal.com"},
    "microsoft": {"microsoft.com", "microsoftonline.com"},
    "hmrc": {"gov.uk"},
    "royal mail": {"royalmail.com"},
}


def domain_of(address):
    return address.rsplit("@", 1)[-1].strip(" >.").lower() if "@" in address else ""


def same_or_subdomain(domain, allowed):
    return any(domain == item or domain.endswith("." + item) for item in allowed)


class HeaderAnalyzer(BaseAnalyzer):
    def analyze(self, content: str) -> list[Finding]:
        findings = []
        message = Parser(policy=policy.default).parsestr(content)
        auth_values = " ".join(message.get_all("Authentication-Results", [] )).lower()

        if not auth_values:
            findings.append(self.finding(
                "Authentication results missing", "Header", "medium", 7,
                "No Authentication-Results header was present to verify sender authentication.",
            ))
            for mechanism in ("spf", "dkim", "dmarc"):
                findings.append(self.finding(
                    f"{mechanism.upper()} result missing", "Header", "low", 4,
                    f"No {mechanism.upper()} result was available in the message headers.",
                ))
        else:
            for mechanism in ("spf", "dkim", "dmarc"):
                match = re.search(rf"\b{mechanism}\s*=\s*([a-z0-9_-]+)", auth_values)
                if not match:
                    findings.append(self.finding(
                        f"{mechanism.upper()} result missing", "Header", "low", 4,
                        f"The Authentication-Results header does not report a {mechanism.upper()} result.",
                    ))
                elif match.group(1) != "pass":
                    status = match.group(1)
                    findings.append(self.finding(
                        f"{mechanism.upper()} {status}", "Header", "low" if status == "none" else "high", 5 if status == "none" else 14,
                        f"The message reports {mechanism.upper()} as {status}, which weakens confidence in the sender.",
                    ))

        from_name, from_address = parseaddr(str(message.get("From", "")))
        from_domain = domain_of(from_address)
        for header_name in ("Return-Path", "Reply-To"):
            candidate = message.get(header_name)
            if not candidate:
                continue
            other_domain = domain_of(parseaddr(str(candidate))[1])
            if from_domain and other_domain and from_domain != other_domain:
                findings.append(self.finding(
                    f"From and {header_name} domains differ", "Header", "medium", 9,
                    f"The visible sender uses {from_domain}, but {header_name} points to {other_domain}.",
                ))

        normalized_name = re.sub(r"[^a-z ]", "", from_name.lower())
        for brand, allowed_domains in BRANDS.items():
            if brand in normalized_name and from_domain and not same_or_subdomain(from_domain, allowed_domains):
                findings.append(self.finding(
                    f"{brand.title()} display-name spoofing", "Header", "high", 15,
                    f"The display name claims to be {brand.title()}, but the sender domain is {from_domain}.",
                ))
        return findings
