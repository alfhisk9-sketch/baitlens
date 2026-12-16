"""
core/hybrid_scoring.py

Hybrid detection engine for BaitLens Phase 2.
Combines AI analysis (40%), existing heuristic rules (40%), and
threat intelligence signals (20%) without replacing the existing rule engine.
"""

from typing import Any, Dict, List, Optional

from core.scoring_engine import (
    calculate_confidence,
    clamp_score,
    classify_threat,
    get_severity,
    get_verdict,
    merge_breakdowns,
)

AI_WEIGHT = 0.40
HEURISTIC_WEIGHT = 0.40
THREAT_INTEL_WEIGHT = 0.20


def derive_threat_intel_score(
    url_results: Optional[Dict[str, Any]] = None,
    email_results: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Compute a 0-100 Threat Intelligence sub-score from domain intelligence
    and email authentication/spoofing telemetry.
    """
    points = 0
    signals: List[str] = []

    if isinstance(url_results, dict) and url_results:
        di = url_results.get("domain_intelligence") or {}
        if di.get("ip_address_used"):
            points += 25
            signals.append("Raw IP host indicator in domain intelligence.")
        if di.get("typosquatting_detected"):
            points += 30
            signals.append(f"Brand typosquatting detected ({di.get('typosquatted_brand')}).")
        if di.get("shortener_detected"):
            points += 15
            signals.append("Destination obfuscated by URL shortener.")
        if di.get("redirect_detected"):
            points += 15
            signals.append("Redirect chain or redirect parameter detected.")
        if di.get("file_extension"):
            points += 20
            signals.append(f"Risky linked file extension ({di.get('file_extension')}).")
        if not di.get("https", True):
            points += 15
            signals.append("Unencrypted HTTP transport detected.")
        if di.get("tld") in {".tk", ".top", ".xyz", ".click", ".gq", ".cf", ".ml", ".zip", ".review", ".work"}:
            points += 15
            signals.append(f"High-abuse TLD ({di.get('tld')}) detected.")

    if isinstance(email_results, dict) and email_results:
        auth = email_results.get("authentication_results") or {}
        for proto in ("spf", "dkim", "dmarc"):
            status = str(auth.get(proto, "")).lower()
            if status in {"fail", "softfail"}:
                points += 25
                signals.append(f"Email authentication {proto.upper()}={status}.")
            elif status in {"none", "missing"}:
                points += 10
                signals.append(f"Email authentication {proto.upper()} missing.")
        for anomaly in email_results.get("spoofing_indicators") or []:
            points += 20
            signals.append(str(anomaly))

    return {
        "score": clamp_score(points),
        "signals": signals,
        "has_intel": bool(url_results or email_results),
    }


def _dedupe(items: List[str]) -> List[str]:
    seen = set()
    out: List[str] = []
    for item in items:
        if isinstance(item, str):
            clean = item.strip()
            if clean and clean not in seen:
                seen.add(clean)
                out.append(clean)
    return out


def calculate_hybrid_score(
    heuristic_results: Dict[str, Any],
    ai_results: Optional[Dict[str, Any]] = None,
    url_results: Optional[Dict[str, Any]] = None,
    email_results: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Merge existing heuristic scoring with AI analysis and threat intelligence.

    Formula when AI is active:
        Final Score = 40% AI Analysis + 40% Existing Heuristics + 20% Threat Intelligence.

    When AI is unavailable/disabled, falls back cleanly without breaking
    existing heuristic verdicts (67% Heuristics + 33% Threat Intel when
    domain/email intel is present, or 100% Heuristics otherwise).
    """
    heuristic_score = clamp_score((heuristic_results or {}).get("score", 0))
    intel = derive_threat_intel_score(url_results=url_results, email_results=email_results)
    intel_score = intel["score"]

    ai_active = bool(isinstance(ai_results, dict) and ai_results.get("ai_enabled"))
    ai_score = clamp_score(ai_results.get("score", 0)) if ai_active else 0

    if ai_active:
        raw_final = (
            (AI_WEIGHT * ai_score)
            + (HEURISTIC_WEIGHT * heuristic_score)
            + (THREAT_INTEL_WEIGHT * intel_score)
        )
        mode = "hybrid_40_40_20"
        weights_applied = {"ai": AI_WEIGHT, "heuristics": HEURISTIC_WEIGHT, "threat_intel": THREAT_INTEL_WEIGHT}
    elif intel["has_intel"]:
        raw_final = (0.67 * heuristic_score) + (0.33 * intel_score)
        mode = "heuristic_with_intel"
        weights_applied = {"ai": 0.0, "heuristics": 0.67, "threat_intel": 0.33}
    else:
        raw_final = float(heuristic_score)
        mode = "heuristic_only"
        weights_applied = {"ai": 0.0, "heuristics": 1.0, "threat_intel": 0.0}

    final_score = clamp_score(int(round(raw_final)))
    verdict = get_verdict(final_score)
    severity = get_severity(final_score)

    heuristic_breakdown = list((heuristic_results or {}).get("breakdown", []))
    ai_breakdown: List[Dict[str, Any]] = []
    if ai_active:
        ai_breakdown.append(
            {"signal": f"AI Threat Assessment ({ai_results.get('provider')})", "points": ai_score}
        )
    if intel["signals"]:
        ai_breakdown.append({"signal": "Threat Intelligence Signals", "points": intel_score})

    combined_breakdown = merge_breakdowns(heuristic_breakdown, ai_breakdown)

    combined_reasons = _dedupe(
        list((heuristic_results or {}).get("risk_reasons", []))
        + (list(ai_results.get("reasoning", [])) if ai_active else [])
        + (list(ai_results.get("red_flags", [])) if ai_active else [])
        + intel["signals"]
    )
    combined_safe = list((heuristic_results or {}).get("safe_signals", []))

    tactics = _dedupe(
        list((heuristic_results or {}).get("tactics", []))
        + (list(ai_results.get("detected_tactics", [])) if ai_active else [])
    )

    if ai_active and ai_results.get("threat_category") and ai_results.get("threat_category") != "SAFE":
        threat_category = str(ai_results["threat_category"]).title()
        if threat_category.startswith("Otp"):
            threat_category = "OTP Scam"
    else:
        threat_category = classify_threat(final_score, combined_breakdown, tactics=tactics)

    base_conf = calculate_confidence(
        final_score,
        combined_breakdown,
        tactics=tactics,
        safe_signals=combined_safe,
    )
    if ai_active:
        ai_conf = clamp_score(ai_results.get("confidence", base_conf))
        confidence = clamp_score(int(round((base_conf + ai_conf) / 2)))
    else:
        confidence = base_conf

    return {
        "score": final_score,
        "verdict": verdict,
        "confidence": confidence,
        "threat_category": threat_category,
        "severity": severity,
        "mode": mode,
        "weights_applied": weights_applied,
        "component_scores": {
            "ai_score": ai_score if ai_active else None,
            "heuristic_score": heuristic_score,
            "threat_intel_score": intel_score,
        },
        "breakdown": combined_breakdown,
        "risk_reasons": combined_reasons,
        "safe_signals": combined_safe,
        "tactics": tactics,
        "matched_keywords": list((heuristic_results or {}).get("matched_keywords", [])),
        "domain_intelligence": dict((heuristic_results or {}).get("domain_intelligence", {})),
        "ai_results": ai_results,
        "evidence": list(ai_results.get("evidence", [])) if ai_active else [],
    }
