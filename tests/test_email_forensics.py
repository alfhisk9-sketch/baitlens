"""
tests/test_email_forensics.py

Unit tests for core/email_forensics.py covering SPF/DKIM/DMARC,
header mismatches, spoofing, brand impersonation, HTML link spoofing, and errors.
"""

import pytest

from core.email_forensics import MAX_EMAIL_SIZE_BYTES, analyze_email


def test_legitimate_authenticated_email() -> None:
    eml = (
        "From: GitHub Notifications <noreply@github.com>\n"
        "Reply-To: noreply@github.com\n"
        "Return-Path: <bounce@github.com>\n"
        "Subject: Weekly repository digest\n"
        "Date: Wed, 16 Dec 2026 10:00:00 +0000\n"
        "Message-ID: <12345@github.com>\n"
        "Authentication-Results: mx.google.com; spf=pass; dkim=pass; dmarc=pass\n"
        "Content-Type: text/plain; charset=utf-8\n\n"
        "View your pull requests at https://github.com.\n"
    )
    res = analyze_email(eml)
    assert res["verdict"] == "Safe"
    assert res["score"] <= 20
    assert res["authentication_results"] == {"spf": "pass", "dkim": "pass", "dmarc": "pass"}
    assert res["spoofing_indicators"] == []
    assert "https://github.com" in res["extracted_urls"]


def test_spoofed_phishing_email_all_indicators() -> None:
    eml = (
        b"From: PayPal Security <alerts@fake-paypal-help.xyz>\n"
        b"Reply-To: attacker@harvest-creds.top\n"
        b"Return-Path: <bounce@other-scam.tk>\n"
        b"Subject: URGENT! Account suspended\n"
        b"Authentication-Results: mx.example.com; spf=fail; dkim=fail; dmarc=fail\n"
        b"Content-Type: text/html; charset=utf-8\n\n"
        b"<html><body>"
        b"<p>Your PayPal account is suspended. Verify your password immediately.</p>"
        b'<p>Click <a href="http://evil-phish.xyz/login">https://www.paypal.com/verify</a></p>'
        b"</body></html>\n"
    )
    res = analyze_email(eml)
    assert res["score"] >= 81
    assert res["verdict"] == "Likely Scam"
    assert res["threat_category"] == "Brand Impersonation"
    assert res["impersonated_brand"] == "PayPal"
    assert res["authentication_results"] == {"spf": "fail", "dkim": "fail", "dmarc": "fail"}
    assert len(res["mismatched_html_links"]) == 1
    assert len(res["spoofing_indicators"]) >= 4
    signals = {item["signal"] for item in res["breakdown"]}
    assert "SPF Failure" in signals
    assert "Reply-To Domain Mismatch" in signals
    assert "Return-Path Domain Mismatch" in signals
    assert "Sender Brand Impersonation" in signals
    assert "HTML Anchor Link Spoofing" in signals


def test_received_spf_and_dkim_signature_header_parsing() -> None:
    eml = (
        "From: Support <help@example.org>\n"
        "Subject: Status check\n"
        "Received-SPF: softfail (domain does not designate sender)\n"
        "DKIM-Signature: v=1; a=rsa-sha256; d=example.org;\n"
        "Content-Type: text/plain; charset=utf-8\n\n"
        "Hello team.\n"
    )
    res = analyze_email(eml)
    assert res["authentication_results"]["spf"] == "softfail"
    assert res["authentication_results"]["dkim"] == "present_unverified"
    assert res["authentication_results"]["dmarc"] == "missing"
    assert "Incomplete Standard Headers" in {b["signal"] for b in res["breakdown"]}


def test_multipart_email_with_attachment_and_missing_from() -> None:
    eml = (
        "MIME-Version: 1.0\n"
        "Subject: Invoice overdue\n"
        "Content-Type: multipart/mixed; boundary=\"BOUNDARY123\"\n\n"
        "--BOUNDARY123\n"
        "Content-Type: text/plain; charset=\"utf-8\"\n\n"
        "Please pay your overdue invoice penalty immediately.\n"
        "--BOUNDARY123\n"
        "Content-Type: text/html; charset=\"utf-8\"\n\n"
        "<html><body><p>Click <a href=\"http://evil.xyz\">http://evil.xyz</a></p></body></html>\n"
        "--BOUNDARY123\n"
        "Content-Type: application/octet-stream\n"
        "Content-Disposition: attachment; filename=\"invoice.pdf\"\n\n"
        "PDFDATA\n"
        "--BOUNDARY123--\n"
    )
    res = analyze_email(eml)
    signals = {b["signal"] for b in res["breakdown"]}
    assert "Missing From Address" in signals
    assert "Financial Pressure" in signals


def test_email_input_validation_errors() -> None:
    with pytest.raises(ValueError, match="empty"):
        analyze_email(b"   ")
    with pytest.raises(ValueError, match="bytes or string"):
        analyze_email(12345)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="5 MB"):
        analyze_email(b"A" * (MAX_EMAIL_SIZE_BYTES + 1))
