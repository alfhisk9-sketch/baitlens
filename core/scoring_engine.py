"""
core/scoring_engine.py

Risk score aggregation, threat classification, confidence calculation,
verdict mapping, and breakdown merging for BaitLens.
"""

from typing import Any, Dict, Iterable, List, Optional

from config.rules import MAX_RISK_SCORE, MIN_RISK_SCORE, VERDICT_THRESHOLDS


def clamp_score(score: int) -> int:
    """
    Clamp a numeric risk score within configured minimum and maximum bounds.

    Args:
        score: Raw calculated risk score.

    Returns:
        Integer score constrained between MIN_RISK_SCORE (0) and
        MAX_RISK_SCORE (100).
    """
    try:
        numeric_score = int(round(float(score)))
    except (TypeError, ValueError):
        return MIN_RISK_SCORE
    return max(MIN_RISK_SCORE, min(MAX_RISK_SCORE, numeric_score))


def get_verdict(score: int) -> str:
    """
    Map a clamped risk score to a human-readable verdict using VERDICT_THRESHOLDS.

    Args:
        score: Numeric risk score (0-100).

    Returns:
        One of 'Safe', 'Low Risk', 'Suspicious', 'High Risk', or 'Likely Scam'.
    """
    bounded_score = clamp_score(score)
    for verdict, (low, high) in VERDICT_THRESHOLDS.items():
        if low <= bounded_score <= high:
            return verdict
    return "Likely Scam"


def get_severity(score: int) -> str:
    """Map a risk score (0-100) to an operational severity tier."""
    bounded = clamp_score(score)
    if bounded <= 20:
        return "Low"
    if bounded <= 40:
        return "Guarded"
    if bounded <= 60:
        return "Elevated"
    if bounded <= 80:
        return "High"
    return "Critical"


def classify_threat(
    score: int,
    breakdown: List[Dict[str, Any]],
    tactics: Optional[List[str]] = None,
) -> str:
    """
    Classify the primary threat category based on triggered signals and score.

    Possible return values:
        Safe, Phishing, Credential Theft, OTP Scam, Lottery Scam,
        Banking Scam, Financial Fraud, Crypto Scam, Brand Impersonation,
        Social Engineering.
    """
    bounded = clamp_score(score)
    signal_names = {
        str(item.get("signal", "")).lower()
        for item in (breakdown or [])
        if isinstance(item, dict)
    }

    if bounded <= 20 and not signal_names:
        return "Safe"

    if any("otp" in s for s in signal_names):
        return "OTP Scam"
    if any("crypto" in s for s in signal_names):
        return "Crypto Scam"
    if any("lottery" in s or "prize" in s for s in signal_names):
        return "Lottery Scam"
    if any("banking" in s for s in signal_names):
        return "Banking Scam"
    if any("financial pressure" in s for s in signal_names):
        return "Financial Fraud"
    if any("typosquatting" in s or "brand & link mismatch" in s for s in signal_names):
        return "Brand Impersonation"
    if any("credential" in s for s in signal_names):
        return "Credential Theft"
    if any(
        token in s
        for s in signal_names
        for token in ("suspicious tld", "url", "punycode", "ip address", "redirect", "file extension")
    ):
        return "Phishing"
    if tactics or any(
        token in s
        for s in signal_names
        for token in ("urgency", "account threat", "scarcity", "authority")
    ):
        return "Social Engineering"

    return "Safe" if bounded <= 20 else "Phishing"


def calculate_confidence(
    score: int,
    breakdown: List[Dict[str, Any]],
    tactics: Optional[List[str]] = None,
    safe_signals: Optional[List[str]] = None,
) -> int:
    """
    Calculate an assessment confidence percentage (0-100) that increases when
    multiple independent indicators corroborate the verdict.
    """
    indicator_count = len(breakdown or [])
    tactic_count = len(tactics or [])
    safe_count = len(safe_signals or [])
    bounded = clamp_score(score)

    if indicator_count == 0:
        # High confidence on explicitly verified safe domains; moderate baseline otherwise
        base_safe_conf = 78 + min(safe_count * 8, 18)
        return min(base_safe_conf, 96)

    # Confidence grows with corroborating signals, tactics, and score extremity
    confidence = 52 + (indicator_count * 9) + (tactic_count * 4) + int(bounded * 0.15)
    return max(55, min(99, confidence))


def _deduplicate_strings(items: Iterable[str]) -> List[str]:
    """Return unique non-empty strings while preserving original order."""
    seen = set()
    unique_items: List[str] = []
    for item in items:
        if not isinstance(item, str):
            continue
        cleaned = item.strip()
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            unique_items.append(cleaned)
    return unique_items


def merge_breakdowns(
    url_breakdown: List[Dict[str, Any]],
    message_breakdown: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """
    Combine URL and message risk breakdowns into a single sorted list.

    Duplicate signal names are merged by keeping the highest point impact so
    the breakdown remains concise and explainable.
    """
    merged_map: Dict[str, int] = {}

    for entry in (url_breakdown or []) + (message_breakdown or []):
        if not isinstance(entry, dict):
            continue
        signal = str(entry.get("signal", "")).strip()
        if not signal:
            continue
        try:
            points = int(entry.get("points", 0))
        except (TypeError, ValueError):
            points = 0

        if signal not in merged_map or points > merged_map[signal]:
            merged_map[signal] = points

    combined = [
        {"signal": signal, "points": points}
        for signal, points in merged_map.items()
    ]
    combined.sort(key=lambda item: item["points"], reverse=True)
    return combined


def calculate_final_score(
    url_results: Optional[Dict[str, Any]] = None,
    message_results: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Combine URL and message analysis outputs into a final risk assessment.

    Scoring rules:
        - When both url_results and message_results are provided:
          70% URL score + 30% Message score.
        - When only one is provided: use that analyzer's score directly.
        - Final score is clamped between 0 and 100.

    Returns:
        Dictionary containing score, verdict, confidence, threat_category,
        severity, breakdown, risk_reasons, safe_signals, tactics, and
        domain_intelligence.
    """
    has_url = isinstance(url_results, dict) and bool(url_results)
    has_message = isinstance(message_results, dict) and bool(message_results)

    if has_url and has_message:
        url_score = clamp_score(url_results.get("score", 0))
        msg_score = clamp_score(message_results.get("score", 0))
        raw_final = (0.70 * url_score) + (0.30 * msg_score)
        final_score = clamp_score(int(round(raw_final)))
    elif has_url:
        final_score = clamp_score(url_results.get("score", 0))
    elif has_message:
        final_score = clamp_score(message_results.get("score", 0))
    else:
        final_score = MIN_RISK_SCORE

    url_breakdown = url_results.get("breakdown", []) if has_url else []
    msg_breakdown = message_results.get("breakdown", []) if has_message else []
    combined_breakdown = merge_breakdowns(url_breakdown, msg_breakdown)

    url_reasons = url_results.get("risk_reasons", []) if has_url else []
    msg_reasons = message_results.get("risk_reasons", []) if has_message else []
    combined_reasons = _deduplicate_strings(list(url_reasons) + list(msg_reasons))

    url_safe = url_results.get("safe_signals", []) if has_url else []
    msg_safe = message_results.get("safe_signals", []) if has_message else []
    combined_safe = _deduplicate_strings(list(url_safe) + list(msg_safe))

    tactics = list(message_results.get("tactics", [])) if has_message else []
    matched_keywords = list(message_results.get("matched_keywords", [])) if has_message else []
    domain_intelligence = dict(url_results.get("domain_intelligence", {})) if has_url else {}

    threat_category = classify_threat(final_score, combined_breakdown, tactics=tactics)
    confidence = calculate_confidence(
        final_score,
        combined_breakdown,
        tactics=tactics,
        safe_signals=combined_safe,
    )
    severity = get_severity(final_score)

    return {
        "score": final_score,
        "verdict": get_verdict(final_score),
        "confidence": confidence,
        "threat_category": threat_category,
        "severity": severity,
        "breakdown": combined_breakdown,
        "risk_reasons": combined_reasons,
        "safe_signals": combined_safe,
        "tactics": tactics,
        "matched_keywords": matched_keywords,
        "domain_intelligence": domain_intelligence,
    }
