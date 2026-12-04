import re
from html.parser import HTMLParser

from .base import BaseAnalyzer


RULES = [
    ("Urgency language", "high", 11, r"\b(?:act now|immediately|urgent|within 24 hours|today only|final notice|verify now)\b",
     "The message pressures the recipient to act quickly, leaving less time to verify it."),
    ("Credential request", "high", 14, r"\b(?:password|sign[ -]?in|log[ -]?in|credentials|one[- ]time code|security code)\b.{0,60}\b(?:confirm|verify|provide|enter|update|send)\b|\b(?:confirm|verify|enter|update)\b.{0,60}\b(?:password|credentials|security code)\b",
     "The message asks the recipient to provide or confirm account credentials or a security code."),
    ("Payment request", "high", 13, r"\b(?:payment|bank details|card details|wire transfer|invoice|refund|billing)\b.{0,50}\b(?:confirm|update|pay|verify|provide|overdue|failed)\b",
     "The message requests payment or financial details in a way that should be independently verified."),
    ("Threat or consequence", "medium", 9, r"\b(?:account suspended|legal action|account will be closed|permanently disabled|prosecution|penalty)\b",
     "The message threatens a negative consequence to pressure a response."),
    ("Generic greeting", "low", 4, r"(?im)^\s*(?:dear\s+customer|dear\s+user|valued\s+customer|hello\s+there)\b",
     "The greeting is generic rather than addressing the recipient by name."),
    ("Dangerous attachment mention", "high", 14, r"\b[\w.-]+\.(?:exe|js|iso|html|zip|vbs|scr|bat|cmd|docm|xlsm|pptm)\b",
     "The message mentions an executable, script, archive, HTML file, or macro-enabled Office attachment."),
]


class TextExtractor(HTMLParser):
    def __init__(self):
        super().__init__()
        self.parts = []

    def handle_data(self, data):
        self.parts.append(data)


class ContentAnalyzer(BaseAnalyzer):
    def analyze(self, content: str):
        extractor = TextExtractor()
        try:
            extractor.feed(content)
        except Exception:
            pass
        text = content + "\n" + " ".join(extractor.parts)
        findings = []
        for label, severity, weight, pattern, explanation in RULES:
            if re.search(pattern, text, re.I):
                findings.append(self.finding(label, "Content", severity, weight, explanation))
        return findings
