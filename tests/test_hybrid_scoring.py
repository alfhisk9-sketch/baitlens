"""
tests/test_hybrid_scoring.py

Unit tests for core/hybrid_scoring.py validating the 40/40/20 weighted blend,
threat intelligence derivation, and offline AI fallback.
"""

from core.hybrid_scoring import calculate_hybrid_score, derive_threat_intel_score


def test_derive_threat_intel_score_from_url_and_email() -> None:
    url_res = {
        "domain_intelligence": {
            "ip_address_used": True,
            "typosquatting_detected": True,
            "typosquatted_brand": "PayPal",
            "shortener_detected": True,
            "redirect_detected": True,
            "file_extension": ".exe",
            "https": False,
            "tld": ".xyz",
        }
    }
    email_res = {
        "authentication_results": {"spf": "fail", "dkim": "missing", "dmarc": "fail"},
        "spoofing_indicators": ["Reply-To mismatch"],
    }
    intel = derive_threat_intel_score(url_results=url_res, email_results=email_res)
    assert intel["has_intel"] is True
    assert intel["score"] == 100
    assert len(intel["signals"]) >= 8


def test_hybrid_scoring_40_40_20_blend() -> None:
    heuristics = {
        "score": 80,
        "breakdown": [{"signal": "Urgency Language", "points": 15}],
        "risk_reasons": ["Uses urgency."],
        "safe_signals": [],
        "tactics": ["Urgency"],
        "matched_keywords": ["urgent"],
    }
    ai_results = {
        "ai_enabled": True,
        "provider": "openai",
        "score": 90,
        "confidence": 92,
        "threat_category": "PHISHING",
        "reasoning": ["AI flagged phishing lure."],
        "red_flags": ["Immediate action required"],
        "detected_tactics": ["Fear"],
        "evidence": [{"tactic": "Urgency", "snippet": "urgent", "explanation": "Rushes user."}],
    }
    url_results = {
        "domain_intelligence": {
            "ip_address_used": False,
            "typosquatting_detected": True,
            "typosquatted_brand": "PayPal",
            "shortener_detected": False,
            "redirect_detected": False,
            "file_extension": None,
            "https": False,
            "tld": ".xyz",
        }
    }
    # Expected threat intel = 30 (typosquat) + 15 (http) + 15 (.xyz) = 60
    # Final = 0.40 * 90 + 0.40 * 80 + 0.20 * 60 = 36 + 32 + 12 = 80
    hybrid = calculate_hybrid_score(heuristics, ai_results=ai_results, url_results=url_results)
    assert hybrid["mode"] == "hybrid_40_40_20"
    assert hybrid["score"] == 80
    assert hybrid["verdict"] == "High Risk"
    assert hybrid["component_scores"] == {"ai_score": 90, "heuristic_score": 80, "threat_intel_score": 60}
    assert "Urgency" in hybrid["tactics"]
    assert "Fear" in hybrid["tactics"]
    assert len(hybrid["evidence"]) == 1


def test_hybrid_scoring_heuristic_fallback_modes() -> None:
    heuristics = {"score": 60, "breakdown": [], "risk_reasons": ["Suspicious"], "safe_signals": []}

    only_heur = calculate_hybrid_score(heuristics, ai_results={"ai_enabled": False})
    assert only_heur["mode"] == "heuristic_only"
    assert only_heur["score"] == 60

    with_intel = calculate_hybrid_score(
        heuristics,
        ai_results=None,
        url_results={"domain_intelligence": {"https": False, "tld": ".xyz"}},
    )
    assert with_intel["mode"] == "heuristic_with_intel"
    # 0.67 * 60 + 0.33 * 30 = 40.2 + 9.9 = 50.1 -> 50
    assert with_intel["score"] == 50
