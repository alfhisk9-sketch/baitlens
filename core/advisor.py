"""
core/advisor.py

Actionable cybersecurity recommendation generator for BaitLens.
"""

from typing import List, Tuple

_MAX_RECOMMENDATIONS = 5

_RECOMMENDATION_RULES: Tuple[Tuple[Tuple[str, ...], str], ...] = (
    (
        ("otp", "one-time", "pin", "cvv", "authentication code"),
        "Never share OTPs or verification codes.",
    ),
    (
        ("credential", "password", "username", "login"),
        "Never enter passwords through links received in emails or messages.",
    ),
    (
        ("mimics trusted brand", "typosquatting", "does not point to an official domain"),
        "Type the organization's URL manually instead of clicking the link.",
    ),
    (
        ("file extension", "executable", "script"),
        "Do not download or execute unexpected attachments or linked files from unknown sources.",
    ),
    (
        ("redirect", "shortener", "hides the true destination"),
        "Expand shortened or redirected links before opening them so you can verify the real destination.",
    ),
    (
        ("top-level domain", "tld"),
        "Validate the website domain through an official source.",
    ),
    (
        ("unencrypted http", "instead of https"),
        "Prefer HTTPS websites when entering sensitive information.",
    ),
    (
        ("raw ip address", "punycode", "'@' symbol", "subdomains", "percent-encoded"),
        "Avoid trusting links with obfuscated paths, raw IP addresses, or lookalike characters.",
    ),
    (
        ("urgency", "fear", "account loss", "suspended", "threat", "authority", "scarcity"),
        "Verify urgent account or authority warnings directly in the official app or website rather than via message links.",
    ),
    (
        ("banking", "payment", "crypto", "wallet", "lottery", "prize", "reward", "financial"),
        "Do not send money, card details, or wallet recovery phrases in response to unsolicited messages.",
    ),
)

_DEFAULT_RECOMMENDATIONS: Tuple[str, ...] = (
    "Verify unexpected links or requests through a trusted, independent channel before taking action.",
    "Enable multi-factor authentication (MFA) on important accounts to reduce account takeover risk.",
    "Double-check the exact domain spelling before entering any personal or financial details.",
)


def generate_recommendations(risk_reasons: List[str]) -> List[str]:
    """
    Generate up to five deduplicated, actionable security recommendations
    based on detected risk reasons, supplemented with safe default guidance.

    Args:
        risk_reasons: List of plain-English risk explanation strings.

    Returns:
        List of up to 5 unique cybersecurity recommendation strings.
    """
    recommendations: List[str] = []
    seen = set()

    def add_recommendation(advice: str) -> None:
        if advice not in seen and len(recommendations) < _MAX_RECOMMENDATIONS:
            seen.add(advice)
            recommendations.append(advice)

    if isinstance(risk_reasons, list):
        combined_text = " ".join(
            reason.lower() for reason in risk_reasons if isinstance(reason, str)
        )
        for triggers, advice in _RECOMMENDATION_RULES:
            if any(trigger in combined_text for trigger in triggers):
                add_recommendation(advice)
            if len(recommendations) >= _MAX_RECOMMENDATIONS:
                return recommendations

    for default_advice in _DEFAULT_RECOMMENDATIONS:
        add_recommendation(default_advice)
        if len(recommendations) >= _MAX_RECOMMENDATIONS:
            break

    return recommendations
