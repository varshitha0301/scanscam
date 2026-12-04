from app.analyzers.header_analyzer import HeaderAnalyzer


def analyze(content):
    return HeaderAnalyzer().analyze(content)


def test_flags_failed_authentication():
    results = analyze("Authentication-Results: mx; spf=fail; dkim=fail; dmarc=fail\n\nBody")
    names = [item.indicator for item in results]
    assert {"SPF fail", "DKIM fail", "DMARC fail"}.issubset(names)


def test_flags_missing_authentication_results():
    assert "Authentication results missing" in [item.indicator for item in analyze("From: a@example.test\n\nHello")]


def test_flags_missing_individual_auth_checks():
    results = analyze("Authentication-Results: mx; spf=pass\n\nHello")
    names = [item.indicator for item in results]
    assert "DKIM result missing" in names
    assert "DMARC result missing" in names


def test_flags_from_and_return_path_mismatch():
    raw = "From: Alice <alice@trusted.example>\nReturn-Path: <bounce@elsewhere.example>\n\nHello"
    assert "From and Return-Path domains differ" in [item.indicator for item in analyze(raw)]


def test_flags_reply_to_mismatch():
    raw = "From: Alice <alice@trusted.example>\nReply-To: reply@elsewhere.example\n\nHello"
    assert "From and Reply-To domains differ" in [item.indicator for item in analyze(raw)]


def test_flags_brand_display_name_spoof():
    raw = 'From: "PayPal Support" <help@not-paypal.example>\n\nHello'
    assert "Paypal display-name spoofing" in [item.indicator for item in analyze(raw)]


def test_does_not_flag_valid_microsoft_sender():
    raw = 'From: "Microsoft Support" <help@microsoft.com>\nAuthentication-Results: mx; spf=pass; dkim=pass; dmarc=pass\n\nHello'
    assert analyze(raw) == []
