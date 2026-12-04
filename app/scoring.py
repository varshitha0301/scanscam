class RiskScorer:
    def score(self, findings):
        score = min(100, sum(int(f.get("weight", 0) if isinstance(f, dict) else f.weight) for f in findings))
        if score >= 60:
            verdict = "High Risk"
        elif score >= 30:
            verdict = "Suspicious"
        else:
            verdict = "Low"
        techniques = []
        seen = set()
        for finding in findings:
            indicator = finding.get("indicator", "") if isinstance(finding, dict) else finding.indicator
            if indicator.startswith(("Visible link text mismatch", "Lookalike domain", "IP address used as host", "Punycode domain")):
                technique = ("T1566.002", "Spearphishing Link")
            elif indicator == "Dangerous attachment mention":
                technique = ("T1566.001", "Spearphishing Attachment")
            elif "spoofing" in indicator.lower() or "domains differ" in indicator.lower():
                technique = ("T1656", "Impersonation")
            else:
                continue
            if technique[0] not in seen:
                seen.add(technique[0])
                techniques.append({"id": technique[0], "name": technique[1]})
        return {"score": score, "verdict": verdict, "attack_techniques": techniques}
