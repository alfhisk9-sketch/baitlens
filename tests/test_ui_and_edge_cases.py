"""
tests/test_ui_and_edge_cases.py

End-to-end Streamlit AppTest and edge-case tests to achieve 90%+ coverage.
"""

from pathlib import Path
from unittest.mock import patch

from streamlit.testing.v1 import AppTest

from core.advisor import generate_recommendations
from core.input_parser import extract_urls, is_url_input, parse_input
from core.report_generator import generate_text_report
from core.url_analyzer import _is_public_hostname, analyze_url
from ui.icons import svg_icon


def test_full_streamlit_phase2_flows(tmp_path) -> None:
    db_file = tmp_path / "ui_test.db"
    app_path = str(Path(__file__).resolve().parent.parent / "app.py")
    at = AppTest.from_file(app_path, default_timeout=15)
    at.session_state["db_path"] = str(db_file)
    at.run()
    assert not at.exception, at.exception

    # URL Analyzer demo flows
    at.button(key="demo_safe_url_btn").click().run()
    at.button(key="demo_risky_url_btn").click().run()
    assert not at.exception, at.exception

    # Message Analyzer flow with mocked AI response
    fake_ai = {
        "ai_enabled": True,
        "provider": "openai",
        "verdict": "PHISHING",
        "score": 90,
        "confidence": 94,
        "threat_category": "PHISHING",
        "reasoning": ["Urgency + credential lure detected."],
        "red_flags": ["Immediate action required"],
        "detected_tactics": ["Urgency", "Credential harvesting"],
        "evidence": [{"tactic": "Urgency", "snippet": "URGENT!", "explanation": "Creates pressure."}],
    }
    with patch("core.ai_message_analyzer.analyze_message_with_ai", return_value=fake_ai), patch(
        "app.analyze_message_with_ai", return_value=fake_ai
    ):
        at.button(key="hero_analyze_msg_btn").click().run()
        at.checkbox(key="message_ai_toggle").set_value(True).run()
        at.button(key="demo_scam_msg_btn").click().run()
    assert not at.exception, at.exception

    # Email Forensics flow via Sample .eml button
    at.button(key="nav_email_btn").click().run()
    assert at.session_state["active_view"] == "Email Forensics"
    at.button(key="demo_sample_eml_btn").click().run()
    assert not at.exception, at.exception
    assert at.session_state["last_email_scan"]["results"]["score"] >= 61

    # Dashboard V2 + Awareness + Team + How It Works
    for nav_key, expected in [
        ("nav_dash_btn", "Threat Dashboard"),
        ("nav_aware_btn", "Security Awareness"),
        ("nav_team_btn", "Team"),
        ("nav_how_btn", "How It Works"),
    ]:
        at.button(key=nav_key).click().run()
        assert not at.exception, at.exception
        assert at.session_state["active_view"] == expected

    # Clear history on Dashboard V2
    at.button(key="nav_dash_btn").click().run()
    assert len(at.session_state["scan_history"]) == 4
    at.button(key="clear_history_btn").click().run()
    assert len(at.session_state["scan_history"]) == 0


def test_remaining_edge_cases_for_high_coverage() -> None:
    # Input parser edge cases
    assert parse_input(None)["input_type"] == "empty"
    assert parse_input(12345)["input_type"] == "message"
    assert extract_urls("See (https://example.com/path(1)) and www.test.org!") == [
        "https://example.com/path(1)",
        "https://www.test.org",
    ]
    assert is_url_input("not a url") is False

    # URL analyzer edge cases & live redirect SSRF check
    assert analyze_url("")["score"] == 0
    assert analyze_url("http://[::1")["score"] == 0
    assert _is_public_hostname("127.0.0.1") is False
    long_url = "https://example.org/" + ("a" * 90)
    assert any(b["signal"] == "Long URL" for b in analyze_url(long_url)["breakdown"])

    # Advisor, report, live redirect mock, and SVG icon helper
    from unittest.mock import MagicMock
    mock_resp = MagicMock()
    mock_resp.history = [MagicMock(), MagicMock()]
    mock_resp.url = "https://final-dest.xyz/login"
    mock_resp.status_code = 200
    with patch("core.url_analyzer._is_public_hostname", return_value=True), patch(
        "core.url_analyzer.requests.Session.head", return_value=mock_resp
    ):
        live_res = analyze_url("https://short-link.xyz/go", check_live=True)
        assert any(b["signal"] == "Multiple Live Redirects" for b in live_res["breakdown"])

    recs = generate_recommendations([])
    assert len(recs) == 3
    report = generate_text_report(
        {
            "score": 0,
            "confidence": 90,
            "verdict": "Safe",
            "threat_category": "Safe",
            "severity": "Low",
            "tactics": ["Urgency"],
            "safe_signals": ["Uses HTTPS encryption."],
        },
        "https://github.com",
        [],
    )
    assert "No risk indicators triggered" in report
    assert "Social Engineering Tactics:" in report
    assert "<svg" in svg_icon("shield")
    assert Path("assets/baitlens-logo.png").exists()
