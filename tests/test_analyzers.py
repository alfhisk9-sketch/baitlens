"""
tests/test_analyzers.py

Unit and scenario tests for BaitLens threat analysis platform modules.
"""

from core.advisor import generate_recommendations
from core.input_parser import classify_input, extract_urls, is_url_input, normalize_text, parse_input
from core.message_analyzer import analyze_message
from core.report_generator import generate_text_report
from core.scoring_engine import (
    calculate_confidence,
    calculate_final_score,
    clamp_score,
    classify_threat,
    get_severity,
    get_verdict,
    merge_breakdowns,
)
from core.url_analyzer import analyze_url


def test_input_parser_url_and_message_classification() -> None:
    assert classify_input("   ") == "empty"
    assert classify_input("https://github.com") == "url"
    assert is_url_input("www.github.com") is True
    assert classify_input("Hello team, meeting at 3 PM.") == "message"

    parsed = parse_input("Check www.example.com and https://github.com and www.example.com.")
    assert parsed["input_type"] == "message_with_urls"
    assert parsed["urls"] == ["https://www.example.com", "https://github.com"]
    assert parsed["url_count"] == 2
    assert normalize_text("  hi\r\nthere  ") == "hi\nthere"
    assert extract_urls("Visit http://example.org/login!") == ["http://example.org/login"]


def test_safe_github_url_verdict() -> None:
    result = analyze_url("https://github.com")
    final = calculate_final_score(url_results=result)
    assert result["verdict"] == "Safe"
    assert final["verdict"] == "Safe"
    assert final["threat_category"] == "Safe"
    assert final["score"] <= 20
    assert final["confidence"] >= 75
    assert final["domain_intelligence"]["https"] is True
    assert final["domain_intelligence"]["tld"] == ".com"


def test_risky_url_verdict() -> None:
    result = analyze_url("http://secure-bank-login-verify-account.xyz")
    final = calculate_final_score(url_results=result)
    assert result["verdict"] == "High Risk"
    assert final["verdict"] == "High Risk"
    assert 61 <= final["score"] <= 80
    signals = {item["signal"] for item in final["breakdown"]}
    assert "Missing HTTPS" in signals
    assert "Suspicious TLD" in signals
    assert "Multiple Hyphens" in signals
    assert "Suspicious URL Keywords" in signals
    assert final["domain_intelligence"]["tld"] == ".xyz"
    assert final["domain_intelligence"]["https"] is False


def test_scam_message_verdict() -> None:
    msg = (
        "URGENT!\n"
        "Your account has been suspended.\n"
        "Verify your password immediately."
    )
    result = analyze_message(msg)
    final = calculate_final_score(message_results=result)
    assert result["verdict"] == "Likely Scam"
    assert final["verdict"] == "Likely Scam"
    assert final["score"] >= 81
    assert "Urgency" in final["tactics"]
    assert "Fear" in final["tactics"]
    assert "Credential Harvesting" in final["tactics"]


def test_url_analyzer_advanced_indicators() -> None:
    ip_result = analyze_url("http://192.168.1.10/login")
    assert any(item["signal"] == "IP Address URL" for item in ip_result["breakdown"])

    puny_result = analyze_url("https://xn--pple-43d.com")
    assert any(item["signal"] == "Punycode Domain" for item in puny_result["breakdown"])

    short_result = analyze_url("https://bit.ly/3abcXYZ")
    assert any(item["signal"] == "URL Shortener" for item in short_result["breakdown"])
    assert short_result["domain_intelligence"]["shortener_detected"] is True

    sub_result = analyze_url("https://login.secure.verify.account.example.com")
    assert any(item["signal"] == "Excessive Subdomains" for item in sub_result["breakdown"])

    at_result = analyze_url("https://trusted.com@evil-site.top/verify")
    assert any(item["signal"] == "@ Symbol in URL" for item in at_result["breakdown"])

    typo_result = analyze_url("https://paypa1-support.com/login")
    assert any(item["signal"] == "Brand Typosquatting" for item in typo_result["breakdown"])
    assert typo_result["domain_intelligence"]["typosquatting_detected"] is True

    adv_result = analyze_url(
        "https://example.org/payload.exe?redirect=https://evil.com&next=http://bad.xyz&a=1&b=2&token=%2520%40%2F"
    )
    adv_signals = {item["signal"] for item in adv_result["breakdown"]}
    assert "Excessive URL Parameters" in adv_signals
    assert "Encoded URL Obfuscation" in adv_signals
    assert "Multiple Redirects" in adv_signals
    assert "Suspicious File Extension" in adv_signals


def test_message_analyzer_social_engineering_tactics_and_categories() -> None:
    tactics_msg = (
        "Final notice from the Compliance Team: only today before midnight, "
        "pay your overdue invoice penalty or face account freeze."
    )
    t_res = analyze_message(tactics_msg)
    assert "Scarcity" in t_res["tactics"]
    assert "Authority" in t_res["tactics"]
    assert "Financial Pressure" in t_res["tactics"]

    otp_msg = "Dear customer, share your OTP and PIN for your bank UPI transaction."
    otp_res = analyze_message(otp_msg)
    otp_final = calculate_final_score(message_results=otp_res)
    assert otp_final["threat_category"] == "OTP Scam"

    crypto_lottery = "Congratulations! You won a bitcoin airdrop jackpot. Share your seed phrase."
    cl_res = analyze_message(crypto_lottery)
    cl_signals = {item["signal"] for item in cl_res["breakdown"]}
    assert "Lottery Scam Indicator" in cl_signals
    assert "Crypto Scam Indicator" in cl_signals

    mismatch_res = analyze_message(
        "Your PayPal account needs verification.",
        urls=["https://unknown-verify-portal.xyz"],
    )
    assert any(item["signal"] == "Brand & Link Mismatch" for item in mismatch_res["breakdown"])


def test_scoring_engine_classification_confidence_and_report() -> None:
    assert clamp_score(-10) == 0
    assert clamp_score(150) == 100
    assert get_verdict(10) == "Safe"
    assert get_verdict(30) == "Low Risk"
    assert get_verdict(50) == "Suspicious"
    assert get_verdict(70) == "High Risk"
    assert get_verdict(95) == "Likely Scam"
    assert get_severity(95) == "Critical"

    assert classify_threat(0, []) == "Safe"
    assert classify_threat(70, [{"signal": "Brand Typosquatting", "points": 20}]) == "Brand Impersonation"

    low_conf = calculate_confidence(25, [{"signal": "Missing HTTPS", "points": 15}])
    high_conf = calculate_confidence(
        85,
        [
            {"signal": "Missing HTTPS", "points": 15},
            {"signal": "Suspicious TLD", "points": 15},
            {"signal": "Brand Typosquatting", "points": 20},
            {"signal": "Suspicious URL Keywords", "points": 20},
        ],
        tactics=["Urgency", "Fear"],
    )
    assert high_conf > low_conf

    merged = merge_breakdowns(
        [{"signal": "Suspicious TLD", "points": 15}],
        [{"signal": "Urgency Language", "points": 15}],
    )
    assert len(merged) == 2

    combined = calculate_final_score(
        url_results={"score": 80, "breakdown": [{"signal": "Suspicious TLD", "points": 15}], "risk_reasons": ["Suspicious TLD"], "safe_signals": []},
        message_results={"score": 50, "breakdown": [{"signal": "OTP Request", "points": 25}], "risk_reasons": ["OTP requested"], "safe_signals": []},
    )
    assert combined["score"] == 71

    recs = generate_recommendations(combined["risk_reasons"])
    assert 1 <= len(recs) <= 5
    assert len(recs) == len(set(recs))

    report = generate_text_report(combined, "http://example.xyz", recs, timestamp="2026-12-16 20:40:00 UTC")
    assert "BAITLENS THREAT ANALYSIS REPORT" in report
    assert "Risk Score: 71/100" in report
    assert "Threat Category:" in report
    assert "Recommendations:" in report
