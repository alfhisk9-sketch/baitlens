"""
core/url_analyzer.py

Static URL phishing and spoofing analyzer for BaitLens.
"""

import difflib
import ipaddress
import re
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

import tldextract

from config.rules import (
    AT_SYMBOL_IN_URL,
    EXCESSIVE_SUBDOMAINS,
    EXTRA_URL_KEYWORD_BONUS,
    IP_ADDRESS_URL,
    KNOWN_SAFE_DOMAINS,
    LONG_URL,
    MAX_RISK_SCORE,
    MAX_SAFE_HYPHENS,
    MAX_SAFE_SUBDOMAINS,
    MAX_SAFE_URL_LENGTH,
    MAX_URL_KEYWORD_POINTS,
    MISSING_HTTPS,
    MULTIPLE_HYPHENS,
    PUNYCODE_DOMAIN,
    SUSPICIOUS_TLD,
    SUSPICIOUS_TLDS,
    SUSPICIOUS_URL_KEYWORD,
    SUSPICIOUS_URL_KEYWORDS,
    TYPOSQUATTING,
    TYPOSQUATTING_SIMILARITY_THRESHOLD,
    URL_SHORTENER,
    URL_SHORTENERS,
    VERDICT_THRESHOLDS,
)

# Use the bundled Public Suffix List offline so static analysis never blocks on network calls
_TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())

_TARGET_BRANDS: Dict[str, Tuple[str, ...]] = {
    "Google": ("google.com",),
    "Microsoft": ("microsoft.com", "live.com", "outlook.com"),
    "Amazon": ("amazon.com", "amazon.in"),
    "PayPal": ("paypal.com",),
    "GitHub": ("github.com",),
}

_HOMOGLYPH_TRANSLATION = str.maketrans(
    {
        "0": "o",
        "1": "l",
        "3": "e",
        "4": "a",
        "5": "s",
        "7": "t",
        "@": "a",
        "$": "s",
    }
)


def _normalize_lookalike(label: str) -> str:
    """Normalize common leetspeak/homoglyph substitutions in a domain label."""
    normalized = label.lower().translate(_HOMOGLYPH_TRANSLATION)
    return normalized.replace("rn", "m").replace("vv", "w")


def _get_verdict(score: int) -> str:
    """Map a numeric risk score (0-100) to a configured verdict label."""
    for verdict, (low, high) in VERDICT_THRESHOLDS.items():
        if low <= score <= high:
            return verdict
    return "Likely Scam"


def _extract_hostname(parsed_url: Any) -> str:
    """Safely extract the lowercase hostname without port or brackets."""
    try:
        hostname = parsed_url.hostname or ""
    except ValueError:
        netloc = getattr(parsed_url, "netloc", "") or ""
        host_part = netloc.rsplit("@", 1)[-1]
        hostname = host_part.split(":", 1)[0]
    return hostname.strip(".").lower()


def _is_ip_address(hostname: str) -> bool:
    """Return True if the hostname is a valid IPv4 or IPv6 literal."""
    if not hostname:
        return False
    try:
        ipaddress.ip_address(hostname.strip("[]"))
        return True
    except ValueError:
        return False


def _has_punycode(hostname: str) -> bool:
    """Return True if any DNS label uses IDN punycode encoding (xn--)."""
    return any(label.startswith("xn--") for label in hostname.split(".") if label)


def _check_typosquatting(
    domain_label: str,
    registered_domain: str,
) -> Optional[str]:
    """
    Detect brand impersonation or typosquatting against monitored brands.

    Returns the matched brand name if suspicious similarity is found, else None.
    """
    if not domain_label:
        return None

    clean_label = re.sub(r"[^a-z0-9]", "", domain_label.lower())
    homoglyph_label = re.sub(r"[^a-z0-9]", "", _normalize_lookalike(domain_label))

    for brand, official_domains in _TARGET_BRANDS.items():
        if registered_domain in official_domains:
            return None

        brand_token = brand.lower()

        if brand_token in clean_label or brand_token in homoglyph_label:
            return brand

        for candidate in {clean_label, homoglyph_label}:
            if not candidate:
                continue
            ratio = difflib.SequenceMatcher(None, candidate, brand_token).ratio()
            if ratio >= TYPOSQUATTING_SIMILARITY_THRESHOLD:
                return brand

    return None


def _find_suspicious_keywords(url_text: str) -> List[str]:
    """Return unique suspicious keywords found inside the URL."""
    lowered = url_text.lower()
    tokens = set(re.findall(r"[a-z0-9]+", lowered))
    matched: List[str] = []

    for keyword in SUSPICIOUS_URL_KEYWORDS:
        kw_lower = keyword.lower()
        if kw_lower in tokens or kw_lower in lowered:
            matched.append(keyword)

    return matched


def analyze_url(url: str) -> Dict[str, Any]:
    """
    Analyze a single URL using static lexical and domain heuristics.

    Args:
        url: URL string to inspect.

    Returns:
        Dictionary containing score, verdict, risk_reasons, safe_signals,
        and breakdown.
    """
    if not isinstance(url, str) or not url.strip():
        return {
            "score": 0,
            "verdict": _get_verdict(0),
            "risk_reasons": [],
            "safe_signals": [],
            "breakdown": [],
        }

    raw_url = url.strip()
    candidate = raw_url if "://" in raw_url else f"https://{raw_url}"

    try:
        parsed = urlparse(candidate)
    except ValueError:
        return {
            "score": 0,
            "verdict": _get_verdict(0),
            "risk_reasons": ["URL format is malformed and could not be parsed cleanly."],
            "safe_signals": [],
            "breakdown": [],
        }

    hostname = _extract_hostname(parsed)
    extracted = _TLD_EXTRACTOR(hostname) if hostname else None
    domain_label = extracted.domain.lower() if extracted and extracted.domain else ""
    suffix = extracted.suffix.lower() if extracted and extracted.suffix else ""
    subdomain = extracted.subdomain.lower() if extracted and extracted.subdomain else ""
    registered_domain = (
        f"{domain_label}.{suffix}" if domain_label and suffix else hostname
    )

    risk_reasons: List[str] = []
    safe_signals: List[str] = []
    breakdown: List[Dict[str, Any]] = []
    total_points = 0

    def add_signal(signal_name: str, points: int, reason: str) -> None:
        nonlocal total_points
        total_points += points
        breakdown.append({"signal": signal_name, "points": points})
        risk_reasons.append(reason)

    scheme = (parsed.scheme or "").lower()
    if scheme == "http":
        add_signal(
            "Missing HTTPS",
            MISSING_HTTPS,
            "Uses unencrypted HTTP instead of HTTPS, leaving traffic exposed.",
        )
    elif scheme == "https":
        safe_signals.append("Uses HTTPS encryption.")

    is_ip = _is_ip_address(hostname)
    if is_ip:
        add_signal(
            "IP Address URL",
            IP_ADDRESS_URL,
            f"Uses a raw IP address ({hostname}) instead of a registered domain name.",
        )

    if hostname and _has_punycode(hostname):
        add_signal(
            "Punycode Domain",
            PUNYCODE_DOMAIN,
            f"Domain '{hostname}' uses punycode (xn--), which can disguise lookalike Unicode characters.",
        )

    if suffix:
        tld_with_dot = f".{suffix}"
        last_tld_segment = f".{suffix.rsplit('.', 1)[-1]}"
        if tld_with_dot in SUSPICIOUS_TLDS or last_tld_segment in SUSPICIOUS_TLDS:
            add_signal(
                "Suspicious TLD",
                SUSPICIOUS_TLD,
                f"Uses high-abuse top-level domain '{last_tld_segment}'.",
            )

    if registered_domain in URL_SHORTENERS or hostname in URL_SHORTENERS:
        add_signal(
            "URL Shortener",
            URL_SHORTENER,
            f"Uses URL shortener '{registered_domain}', which hides the true destination.",
        )

    subdomain_labels = [
        lbl for lbl in subdomain.split(".") if lbl and lbl != "www"
    ]
    if len(subdomain_labels) > MAX_SAFE_SUBDOMAINS:
        add_signal(
            "Excessive Subdomains",
            EXCESSIVE_SUBDOMAINS,
            f"Contains {len(subdomain_labels)} subdomains, a common technique to mimic trusted sites.",
        )

    if "@" in (parsed.netloc or ""):
        add_signal(
            "@ Symbol in URL",
            AT_SYMBOL_IN_URL,
            "Contains an '@' symbol in the domain section, which can obscure the actual destination host.",
        )

    if len(raw_url) > MAX_SAFE_URL_LENGTH:
        add_signal(
            "Long URL",
            LONG_URL,
            f"URL length ({len(raw_url)} characters) exceeds normal thresholds ({MAX_SAFE_URL_LENGTH}), often used to hide parameters.",
        )

    hyphen_count = (registered_domain or hostname).count("-")
    if hyphen_count >= MAX_SAFE_HYPHENS:
        add_signal(
            "Multiple Hyphens",
            MULTIPLE_HYPHENS,
            f"Domain contains {hyphen_count} hyphens, which is frequently seen in spoofed domains.",
        )

    is_known_safe = registered_domain in KNOWN_SAFE_DOMAINS
    if is_known_safe:
        safe_signals.append(f"Registered domain '{registered_domain}' is a known trusted domain.")

    matched_keywords = _find_suspicious_keywords(
        f"{hostname}{parsed.path or ''}{parsed.query or ''}"
    )
    if matched_keywords and not is_known_safe:
        keyword_points = min(
            SUSPICIOUS_URL_KEYWORD + max(0, len(matched_keywords) - 1) * EXTRA_URL_KEYWORD_BONUS,
            MAX_URL_KEYWORD_POINTS,
        )
        preview = ", ".join(matched_keywords[:5])
        add_signal(
            "Suspicious URL Keywords",
            keyword_points,
            f"Contains sensitive or lure keyword(s) in URL: {preview}.",
        )

    if not is_ip and not is_known_safe:
        spoofed_brand = _check_typosquatting(domain_label, registered_domain)
        if spoofed_brand:
            add_signal(
                "Brand Typosquatting",
                TYPOSQUATTING,
                f"Domain '{registered_domain}' closely mimics trusted brand '{spoofed_brand}'.",
            )

    if not breakdown and not is_known_safe and hostname:
        safe_signals.append("No structural or lexical phishing indicators found in the URL.")

    final_score = min(total_points, MAX_RISK_SCORE)
    verdict = _get_verdict(final_score)

    return {
        "score": final_score,
        "verdict": verdict,
        "risk_reasons": risk_reasons,
        "safe_signals": safe_signals,
        "breakdown": breakdown,
    }
