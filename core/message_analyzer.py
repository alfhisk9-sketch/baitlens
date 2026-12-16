"""
core/message_analyzer.py

Social-engineering and phishing message analyzer for BaitLens.
"""

import re
from typing import Any, Dict, Iterable, List, Optional, Sequence
from urllib.parse import urlparse

import tldextract

from config.rules import (
    ACCOUNT_THREAT,
    ACCOUNT_THREAT_KEYWORDS,
    AUTHORITY_ABUSE,
    AUTHORITY_KEYWORDS,
    BANKING_SCAM,
    BANKING_SCAM_KEYWORDS,
    BRAND_LINK_MISMATCH,
    CREDENTIAL_KEYWORDS,
    CREDENTIAL_REQUEST,
    CRYPTO_SCAM,
    CRYPTO_SCAM_KEYWORDS,
    FINANCIAL_PRESSURE,
    FINANCIAL_PRESSURE_KEYWORDS,
    GENERIC_GREETING,
    GENERIC_GREETINGS,
    LOTTERY_PRIZE_KEYWORDS,
    LOTTERY_SCAM,
    MAX_RISK_SCORE,
    MESSAGE_URGENCY,
    OTP_KEYWORDS,
    OTP_REQUEST,
    PHISHING_TRIAD_BONUS,
    PRIZE_SCAM,
    SCARCITY_KEYWORDS,
    SCARCITY_TACTIC,
    TRUSTED_BRAND_DOMAINS,
    TRUSTED_BRANDS,
    URGENCY_KEYWORDS,
    VERDICT_THRESHOLDS,
)

_TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())

_LOTTERY_INDICATORS = frozenset({"winner", "won", "lottery", "jackpot"})


def _get_verdict(score: int) -> str:
    """Map a numeric risk score (0-100) to a configured verdict label."""
    for verdict, (low, high) in VERDICT_THRESHOLDS.items():
        if low <= score <= high:
            return verdict
    return "Likely Scam"


def _match_keywords(text: str, keywords: Iterable[str]) -> List[str]:
    """
    Find keywords present in text using whole-word or phrase boundary matching
    to minimize false positives on substrings.
    """
    matched: List[str] = []
    for kw in keywords:
        pattern = r"\b" + re.escape(kw.lower()) + r"\b"
        if re.search(pattern, text):
            matched.append(kw)
    return matched


def _detect_mentioned_brands(text: str) -> List[str]:
    """Identify trusted brand names mentioned in the message text."""
    mentioned: List[str] = []
    for brand in TRUSTED_BRANDS:
        pattern = r"\b" + re.escape(brand.lower()) + r"\b"
        if re.search(pattern, text):
            mentioned.append(brand)
    return mentioned


def _extract_registered_domain(url: str) -> str:
    """Extract the registered domain (e.g. paypal.com) from a URL string."""
    if not url:
        return ""
    candidate = url.strip()
    if "://" not in candidate:
        candidate = f"https://{candidate}"
    try:
        parsed = urlparse(candidate)
        hostname = (parsed.hostname or "").strip(".").lower()
    except ValueError:
        return ""

    if not hostname:
        return ""

    ext = _TLD_EXTRACTOR(hostname)
    if ext.domain and ext.suffix:
        return f"{ext.domain.lower()}.{ext.suffix.lower()}"
    return hostname


def _check_brand_link_mismatch(
    mentioned_brands: Sequence[str],
    urls: Sequence[str],
) -> List[str]:
    """
    Check if a message mentions a trusted brand while linking only to
    unrelated domains.
    """
    if not mentioned_brands or not urls:
        return []

    url_domains = [
        dom for dom in (_extract_registered_domain(u) for u in urls) if dom
    ]
    if not url_domains:
        return []

    mismatches: List[str] = []
    for brand in mentioned_brands:
        official_domains = TRUSTED_BRAND_DOMAINS.get(brand, ())
        if not official_domains:
            continue
        has_official_link = any(dom in official_domains for dom in url_domains)
        if not has_official_link:
            mismatches.append(brand)

    return mismatches


def analyze_message(
    text: str,
    urls: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """
    Analyze a text message for phishing, urgency, credential harvesting,
    social-engineering tactics, and financial scam indicators.

    Args:
        text: Message content pasted by the user.
        urls: Optional list of URLs extracted from the message for
            brand-link mismatch checks.

    Returns:
        Dictionary containing score, verdict, risk_reasons, safe_signals,
        breakdown, detected_brands, tactics, and matched_keywords.
    """
    if not isinstance(text, str) or not text.strip():
        return {
            "score": 0,
            "verdict": _get_verdict(0),
            "risk_reasons": [],
            "safe_signals": [],
            "breakdown": [],
            "detected_brands": [],
            "tactics": [],
            "matched_keywords": [],
        }

    lowered = text.lower()
    risk_reasons: List[str] = []
    safe_signals: List[str] = []
    breakdown: List[Dict[str, Any]] = []
    tactics: List[str] = []
    matched_keywords: List[str] = []
    total_points = 0

    def record_keywords(hits: Sequence[str]) -> None:
        for hit in hits:
            if hit not in matched_keywords:
                matched_keywords.append(hit)

    def add_signal(signal_name: str, points: int, reason: str) -> None:
        nonlocal total_points
        total_points += points
        breakdown.append({"signal": signal_name, "points": points})
        risk_reasons.append(reason)

    def add_tactic(tactic_name: str) -> None:
        if tactic_name not in tactics:
            tactics.append(tactic_name)

    urgency_hits = _match_keywords(lowered, URGENCY_KEYWORDS)
    if urgency_hits:
        record_keywords(urgency_hits)
        add_tactic("Urgency")
        add_signal(
            "Urgency Language",
            MESSAGE_URGENCY,
            f"Uses high-pressure urgency phrasing ({', '.join(urgency_hits[:3])}) to rush action.",
        )

    threat_hits = _match_keywords(lowered, ACCOUNT_THREAT_KEYWORDS)
    if threat_hits:
        record_keywords(threat_hits)
        add_tactic("Fear")
        add_signal(
            "Account Threat",
            ACCOUNT_THREAT,
            f"Threatens account loss or restriction ({', '.join(threat_hits[:3])}) to trigger fear.",
        )

    scarcity_hits = _match_keywords(lowered, SCARCITY_KEYWORDS)
    if scarcity_hits:
        record_keywords(scarcity_hits)
        add_tactic("Scarcity")
        add_signal(
            "Scarcity Tactic",
            SCARCITY_TACTIC,
            f"Applies artificial scarcity ({', '.join(scarcity_hits[:3])}) to discourage careful verification.",
        )

    authority_hits = _match_keywords(lowered, AUTHORITY_KEYWORDS)
    if authority_hits:
        record_keywords(authority_hits)
        add_tactic("Authority")
        add_signal(
            "Authority Abuse",
            AUTHORITY_ABUSE,
            f"Invokes authority or official department names ({', '.join(authority_hits[:3])}) to force compliance.",
        )

    credential_hits = _match_keywords(lowered, CREDENTIAL_KEYWORDS)
    if credential_hits:
        record_keywords(credential_hits)
        add_tactic("Credential Harvesting")
        add_signal(
            "Credential Request",
            CREDENTIAL_REQUEST,
            f"Requests or references sensitive login credentials ({', '.join(credential_hits[:3])}).",
        )

    otp_hits = _match_keywords(lowered, OTP_KEYWORDS)
    if otp_hits:
        record_keywords(otp_hits)
        add_tactic("Credential Harvesting")
        add_signal(
            "OTP / Verification Code Request",
            OTP_REQUEST,
            f"Asks for one-time codes, PIN, or CVV ({', '.join(otp_hits[:3])}), which legitimate services never request via links.",
        )

    if urgency_hits and threat_hits and (credential_hits or otp_hits):
        add_signal(
            "Phishing Triad (Urgency + Threat + Credential Lure)",
            PHISHING_TRIAD_BONUS,
            "Combines urgency, account suspension threats, and credential harvesting in one message.",
        )

    banking_hits = _match_keywords(lowered, BANKING_SCAM_KEYWORDS)
    if banking_hits:
        record_keywords(banking_hits)
        add_tactic("Financial Pressure")
        add_signal(
            "Banking / Payment Lure",
            BANKING_SCAM,
            f"References banking or payment terms ({', '.join(banking_hits[:3])}) common in financial phishing.",
        )

    pressure_hits = _match_keywords(lowered, FINANCIAL_PRESSURE_KEYWORDS)
    if pressure_hits:
        record_keywords(pressure_hits)
        add_tactic("Financial Pressure")
        add_signal(
            "Financial Pressure",
            FINANCIAL_PRESSURE,
            f"Uses financial penalty or billing pressure ({', '.join(pressure_hits[:3])}) to compel action.",
        )

    lottery_prize_hits = _match_keywords(lowered, LOTTERY_PRIZE_KEYWORDS)
    lottery_hits = [kw for kw in lottery_prize_hits if kw in _LOTTERY_INDICATORS]
    prize_hits = [kw for kw in lottery_prize_hits if kw not in _LOTTERY_INDICATORS]

    if lottery_hits:
        record_keywords(lottery_hits)
        add_tactic("Prize Bait")
        add_signal(
            "Lottery Scam Indicator",
            LOTTERY_SCAM,
            f"Contains unsolicited lottery/winning claims ({', '.join(lottery_hits[:3])}).",
        )
    elif prize_hits:
        record_keywords(prize_hits)
        add_tactic("Prize Bait")
        add_signal(
            "Prize / Reward Lure",
            PRIZE_SCAM,
            f"Offers unexpected prizes or rewards ({', '.join(prize_hits[:3])}) to entice clicks.",
        )

    crypto_hits = _match_keywords(lowered, CRYPTO_SCAM_KEYWORDS)
    if crypto_hits:
        record_keywords(crypto_hits)
        add_tactic("Financial Pressure")
        add_signal(
            "Crypto Scam Indicator",
            CRYPTO_SCAM,
            f"References high-risk crypto/wallet recovery terms ({', '.join(crypto_hits[:3])}).",
        )

    greeting_hits = _match_keywords(lowered, GENERIC_GREETINGS)
    if greeting_hits:
        add_signal(
            "Generic Greeting",
            GENERIC_GREETING,
            f"Uses an impersonal mass-phishing greeting ('{greeting_hits[0]}').",
        )

    detected_brands = _detect_mentioned_brands(lowered)
    if detected_brands:
        add_tactic("Authority")
    if urls:
        mismatched_brands = _check_brand_link_mismatch(detected_brands, urls)
        if mismatched_brands:
            add_signal(
                "Brand & Link Mismatch",
                BRAND_LINK_MISMATCH,
                f"Mentions {', '.join(mismatched_brands)} but the included link does not point to an official domain.",
            )

    if not breakdown:
        safe_signals.append("No common phishing or social-engineering language detected in the message.")

    final_score = min(total_points, MAX_RISK_SCORE)
    verdict = _get_verdict(final_score)

    return {
        "score": final_score,
        "verdict": verdict,
        "risk_reasons": risk_reasons,
        "safe_signals": safe_signals,
        "breakdown": breakdown,
        "detected_brands": detected_brands,
        "tactics": tactics,
        "matched_keywords": matched_keywords,
    }
