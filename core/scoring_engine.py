"""
core/scoring_engine.py

Risk score aggregation, verdict mapping, and breakdown merging for BaitLens.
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

    Args:
        url_breakdown: Signal breakdown items produced by url_analyzer.
        message_breakdown: Signal breakdown items produced by message_analyzer.

    Returns:
        Combined list of {"signal": str, "points": int} dictionaries sorted by
        points in descending order.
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

    Args:
        url_results: Output dictionary from analyze_url, or None.
        message_results: Output dictionary from analyze_message, or None.

    Returns:
        Dictionary containing score, verdict, breakdown, risk_reasons,
        and safe_signals.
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

    return {
        "score": final_score,
        "verdict": get_verdict(final_score),
        "breakdown": combined_breakdown,
        "risk_reasons": combined_reasons,
        "safe_signals": combined_safe,
    }
