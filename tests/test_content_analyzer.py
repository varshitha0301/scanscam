from app.analyzers.content_analyzer import ContentAnalyzer


def names(content):
    return [finding.indicator for finding in ContentAnalyzer().analyze(content)]


def test_detects_urgency():
    assert "Urgency language" in names("Act now to keep your access.")


def test_detects_credential_request():
    assert "Credential request" in names("Please verify your password before sign-in.")


def test_detects_payment_request():
    assert "Payment request" in names("Your payment failed, update your card details.")


def test_detects_account_threat():
    assert "Threat or consequence" in names("Your account suspended notice is final.")


def test_detects_generic_greeting():
    assert "Generic greeting" in names("Dear customer,\nYour message is ready.")


def test_detects_dangerous_attachment():
    assert "Dangerous attachment mention" in names("Please review the attached invoice.xlsm.")


def test_does_not_flag_neutral_content():
    assert names("Hello Sam,\nThe meeting notes are ready for Friday.") == []
