from app.analyzers.base import Finding
from app.scoring import RiskScorer


def test_low_score_band():
    assert RiskScorer().score([])["verdict"] == "Low"


def test_suspicious_score_band():
    findings = [Finding("One", "Header", "low", 30, "Reason")]
    assert RiskScorer().score(findings)["verdict"] == "Suspicious"


def test_high_risk_score_band():
    findings = [Finding("One", "Header", "high", 60, "Reason")]
    assert RiskScorer().score(findings)["verdict"] == "High Risk"


def test_score_caps_at_one_hundred():
    findings = [Finding("One", "URL", "high", 70, "Reason"), Finding("Two", "URL", "high", 70, "Reason")]
    assert RiskScorer().score(findings)["score"] == 100


def test_attack_mapping_deduplicates_link_technique():
    findings = [
        Finding("Lookalike domain", "URL", "high", 18, "Reason"),
        Finding("IP address used as host", "URL", "high", 15, "Reason"),
    ]
    result = RiskScorer().score(findings)
    assert result["attack_techniques"] == [{"id": "T1566.002", "name": "Spearphishing Link"}]


def test_attack_mapping_uses_impersonation_and_attachment():
    findings = [
        Finding("Paypal display-name spoofing", "Header", "high", 15, "Reason"),
        Finding("Dangerous attachment mention", "Content", "high", 14, "Reason"),
    ]
    ids = {item["id"] for item in RiskScorer().score(findings)["attack_techniques"]}
    assert ids == {"T1656", "T1566.001"}
