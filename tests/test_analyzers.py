"""
tests/test_analyzers.py

Unit and scenario tests for BaitLens core modules.
"""

from core.advisor import generate_recommendations
from core.input_parser import classify_input, extract_urls, is_url_input, normalize_text, parse_input
from core.message_analyzer import analyze_message
from core.scoring_engine import calculate_final_score, clamp_score, get_verdict, merge_breakdowns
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
    assert final["score"] <= 20
    assert any("HTTPS" in sig for sig in final["safe_signals"])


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


def test_scam_message_verdict() -> None:
    msg = (
        "URGENT!\n\n"
        "Your account has been suspended.\n\n"
        "Verify your password immediately."
    )
    result = analyze_message(msg)
    final = calculate_final_score(message_results=result)
    assert result["verdict"] == "Likely Scam"
    assert final["verdict"] == "Likely Scam"
    assert final["score"] >= 81


def test_url_analyzer_additional_indicators() -> None:
    ip_result = analyze_url("http://192.168.1.10/login")
    assert any(item["signal"] == "IP Address URL" for item in ip_result["breakdown"])

    puny_result = analyze_url("https://xn--pple-43d.com")
    assert any(item["signal"] == "Punycode Domain" for item in puny_result["breakdown"])

    short_result = analyze_url("https://bit.ly/3abcXYZ")
    assert any(item["signal"] == "URL Shortener" for item in short_result["breakdown"])

    sub_result = analyze_url("https://login.secure.verify.account.example.com")
    assert any(item["signal"] == "Excessive Subdomains" for item in sub_result["breakdown"])

    at_result = analyze_url("https://trusted.com@evil-site.top/verify")
    assert any(item["signal"] == "@ Symbol in URL" for item in at_result["breakdown"])

    typo_result = analyze_url("https://paypa1-support.com/login")
    assert any(item["signal"] == "Brand Typosquatting" for item in typo_result["breakdown"])


def test_message_analyzer_scam_categories_and_brand_mismatch() -> None:
    otp_msg = "Dear customer, share your OTP and PIN for your bank UPI transaction."
    otp_res = analyze_message(otp_msg)
    otp_signals = {item["signal"] for item in otp_res["breakdown"]}
    assert "Generic Greeting" in otp_signals
    assert "OTP / Verification Code Request" in otp_signals
    assert "Banking / Payment Lure" in otp_signals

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


def test_scoring_engine_and_advisor() -> None:
    assert clamp_score(-10) == 0
    assert clamp_score(150) == 100
    assert get_verdict(10) == "Safe"
    assert get_verdict(30) == "Low Risk"
    assert get_verdict(50) == "Suspicious"
    assert get_verdict(70) == "High Risk"
    assert get_verdict(95) == "Likely Scam"

    merged = merge_breakdowns(
        [{"signal": "Suspicious TLD", "points": 15}],
        [{"signal": "Urgency Language", "points": 15}],
    )
    assert len(merged) == 2

    combined = calculate_final_score(
        url_results={"score": 80, "breakdown": [], "risk_reasons": ["Suspicious TLD"], "safe_signals": []},
        message_results={"score": 50, "breakdown": [], "risk_reasons": ["OTP requested"], "safe_signals": []},
    )
    assert combined["score"] == 71  # 0.70 * 80 + 0.30 * 50 = 71

    recs = generate_recommendations(
        [
            "Asks for OTP code.",
            "Requests password credentials.",
            "Uses high-abuse top-level domain '.xyz'.",
            "Domain closely mimics trusted brand 'PayPal'.",
            "Uses unencrypted HTTP instead of HTTPS.",
        ]
    )
    assert 1 <= len(recs) <= 5
    assert len(recs) == len(set(recs))
