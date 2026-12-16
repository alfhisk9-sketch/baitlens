"""
core/report_generator.py

Plain-text threat analysis report builder for BaitLens.
"""

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


def generate_text_report(
    analysis_result: Dict[str, Any],
    raw_input: str,
    recommendations: List[str],
    timestamp: Optional[str] = None,
) -> str:
    """
    Build a structured plain-text threat analysis report suitable for download.

    Args:
        analysis_result: Final output dictionary from calculate_final_score.
        raw_input: Original URL or message submitted by the user.
        recommendations: Security recommendations from generate_recommendations.
        timestamp: Optional formatted date/time string; defaults to current UTC time.

    Returns:
        Formatted plain-text report string.
    """
    report_date = timestamp or datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    score = analysis_result.get("score", 0)
    confidence = analysis_result.get("confidence", 0)
    verdict = analysis_result.get("verdict", "Safe")
    threat_category = analysis_result.get("threat_category", "Safe")
    severity = analysis_result.get("severity", "Low")
    breakdown = analysis_result.get("breakdown", [])
    risk_reasons = analysis_result.get("risk_reasons", [])
    safe_signals = analysis_result.get("safe_signals", [])
    tactics = analysis_result.get("tactics", [])

    lines: List[str] = [
        "================================",
        "BAITLENS THREAT ANALYSIS REPORT",
        "================================",
        "",
        f"Date: {report_date}",
        f"Input: {raw_input.strip()}",
        f"Risk Score: {score}/100",
        f"Confidence: {confidence}%",
        f"Verdict: {verdict}",
        f"Threat Category: {threat_category}",
        f"Severity: {severity}",
        "",
        "Findings:",
    ]

    if breakdown:
        for item in breakdown:
            lines.append(f"  - +{item.get('points', 0)} {item.get('signal', 'Signal')}")
    else:
        lines.append("  - No risk indicators triggered.")

    if risk_reasons:
        lines.append("")
        lines.append("Detailed Risk Reasons:")
        for reason in risk_reasons:
            lines.append(f"  * {reason}")

    if tactics:
        lines.append("")
        lines.append(f"Social Engineering Tactics: {', '.join(tactics)}")

    if safe_signals:
        lines.append("")
        lines.append("Safe Signals:")
        for sig in safe_signals:
            lines.append(f"  + {sig}")

    lines.append("")
    lines.append("Recommendations:")
    if recommendations:
        for idx, rec in enumerate(recommendations, start=1):
            lines.append(f"  {idx}. {rec}")
    else:
        lines.append("  1. Continue practicing safe browsing habits.")

    lines.extend(
        [
            "",
            "--------------------------------",
            "BaitLens - See the bait before you click.",
            "Educational cybersecurity awareness platform.",
        ]
    )

    return "\n".join(lines)
