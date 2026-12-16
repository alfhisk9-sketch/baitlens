"""
core/url_analyzer.py

Static and optional live-redirect URL phishing and spoofing analyzer for BaitLens.
"""

import difflib
import ipaddress
import re
import socket
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, unquote, urlparse

import requests
import tldextract

from config.rules import (
    AT_SYMBOL_IN_URL,
    ENCODED_URL_OBFUSCATION,
    EXCESSIVE_SUBDOMAINS,
    EXCESSIVE_URL_PARAMS,
    EXTRA_URL_KEYWORD_BONUS,
    IP_ADDRESS_URL,
    KNOWN_SAFE_DOMAINS,
    LONG_URL,
    MAX_REDIRECT_HOPS,
    MAX_RISK_SCORE,
    MAX_SAFE_HYPHENS,
    MAX_SAFE_PERCENT_ENCODINGS,
    MAX_SAFE_SUBDOMAINS,
    MAX_SAFE_URL_LENGTH,
    MAX_SAFE_URL_PARAMS,
    MAX_URL_KEYWORD_POINTS,
    MISSING_HTTPS,
    MULTIPLE_HYPHENS,
    MULTIPLE_REDIRECT_CHAIN,
    PUNYCODE_DOMAIN,
    REDIRECT_PARAM_NAMES,
    REQUEST_TIMEOUT_SECONDS,
    SUSPICIOUS_FILE_EXTENSION,
    SUSPICIOUS_FILE_EXTENSIONS,
    SUSPICIOUS_REDIRECT_PARAM,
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

_PERCENT_ENCODING_RE = re.compile(r"%[0-9a-fA-F]{2}")
_EMBEDDED_URL_RE = re.compile(r"(?:https?://|www\.)", re.IGNORECASE)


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


def _is_public_hostname(hostname: str) -> bool:
    """Basic SSRF guard ensuring live checks never target private/local IPs."""
    if not hostname:
        return False
    try:
        infos = socket.getaddrinfo(hostname, None)
        for info in infos:
            ip_str = info[4][0]
            ip_obj = ipaddress.ip_address(ip_str)
            if (
                ip_obj.is_private
                or ip_obj.is_loopback
                or ip_obj.is_link_local
                or ip_obj.is_multicast
                or ip_obj.is_reserved
            ):
                return False
        return True
    except OSError:
        return False


def _inspect_live_redirects(url: str) -> Dict[str, Any]:
    """
    Perform a safe, read-only HEAD request to trace HTTP redirect hops.
    Skips private/loopback addresses and enforces strict timeout and hop caps.
    """
    try:
        parsed = urlparse(url)
        hostname = _extract_hostname(parsed)
        if not _is_public_hostname(hostname):
            return {"checked": False, "hops": 0, "final_url": url, "error": "Non-public or unresolvable host"}

        session = requests.Session()
        session.max_redirects = MAX_REDIRECT_HOPS
        response = session.head(
            url,
            allow_redirects=True,
            timeout=REQUEST_TIMEOUT_SECONDS,
            headers={"User-Agent": "BaitLens-SecurityInspector/1.0"},
        )
        return {
            "checked": True,
            "hops": len(response.history),
            "final_url": response.url,
            "status_code": response.status_code,
            "error": None,
        }
    except requests.RequestException as exc:
        return {"checked": False, "hops": 0, "final_url": url, "error": str(exc)}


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


def _detect_suspicious_extension(path: str) -> Optional[str]:
    """Check if the URL path ends with a high-risk executable or script extension."""
    clean_path = (path or "").split(";", 1)[0].strip().lower()
    for ext in SUSPICIOUS_FILE_EXTENSIONS:
        if clean_path.endswith(ext):
            return ext
    return None


def _detect_redirect_indicators(parsed_url: Any) -> Tuple[bool, bool, int]:
    """
    Inspect query parameters and path for embedded redirect targets.

    Returns:
        Tuple of (has_redirect_param, has_multiple_redirects, redirect_target_count).
    """
    query_dict = parse_qs(parsed_url.query or "", keep_blank_values=True)
    redirect_targets = 0
    has_redirect_param = False

    for param_name, values in query_dict.items():
        param_lower = param_name.lower()
        decoded_values = [unquote(v) for v in values]
        url_like_values = sum(1 for val in decoded_values if _EMBEDDED_URL_RE.search(val))

        if param_lower in REDIRECT_PARAM_NAMES and any(decoded_values):
            has_redirect_param = True
            redirect_targets += max(1, url_like_values)
        elif url_like_values > 0:
            has_redirect_param = True
            redirect_targets += url_like_values

    decoded_full_query = unquote(parsed_url.query or "")
    embedded_matches = len(_EMBEDDED_URL_RE.findall(decoded_full_query))
    redirect_targets = max(redirect_targets, embedded_matches)

    return has_redirect_param, redirect_targets >= 2, redirect_targets


def analyze_url(url: str, check_live: bool = False) -> Dict[str, Any]:
    """
    Analyze a single URL using static lexical, structural, and optional live
    redirect heuristics.

    Args:
        url: URL string to inspect.
        check_live: When True, performs a bounded read-only HEAD request to
            count live HTTP redirect hops. Defaults to False (offline-safe).

    Returns:
        Dictionary containing score, verdict, risk_reasons, safe_signals,
        breakdown, and domain_intelligence.
    """
    if not isinstance(url, str) or not url.strip():
        return {
            "score": 0,
            "verdict": _get_verdict(0),
            "risk_reasons": [],
            "safe_signals": [],
            "breakdown": [],
            "domain_intelligence": {},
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
            "domain_intelligence": {},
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

    is_shortener = registered_domain in URL_SHORTENERS or hostname in URL_SHORTENERS
    if is_shortener:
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

    spoofed_brand = None
    if not is_ip and not is_known_safe:
        spoofed_brand = _check_typosquatting(domain_label, registered_domain)
        if spoofed_brand:
            add_signal(
                "Brand Typosquatting",
                TYPOSQUATTING,
                f"Domain '{registered_domain}' closely mimics trusted brand '{spoofed_brand}'.",
            )

    # Step 10: Advanced URL analysis (parameters, encoding, redirects, file extensions)
    query_params = parse_qs(parsed.query or "", keep_blank_values=True)
    param_count = len(query_params)
    if param_count > MAX_SAFE_URL_PARAMS and not is_known_safe:
        add_signal(
            "Excessive URL Parameters",
            EXCESSIVE_URL_PARAMS,
            f"URL carries {param_count} query parameters, often used for tracking or payload injection.",
        )

    encoded_matches = _PERCENT_ENCODING_RE.findall(raw_url)
    encoded_count = len(encoded_matches)
    if (encoded_count > MAX_SAFE_PERCENT_ENCODINGS or "%25" in raw_url) and not is_known_safe:
        add_signal(
            "Encoded URL Obfuscation",
            ENCODED_URL_OBFUSCATION,
            f"Contains {encoded_count} percent-encoded sequence(s) that can mask malicious paths or domains.",
        )

    has_redirect_param, has_multi_redirect, redirect_count = _detect_redirect_indicators(parsed)
    if has_multi_redirect and not is_known_safe:
        add_signal(
            "Multiple Redirects",
            MULTIPLE_REDIRECT_CHAIN,
            f"Embeds {redirect_count} nested redirect targets in the query string to evade inspection.",
        )
    elif has_redirect_param and not is_known_safe:
        add_signal(
            "Suspicious Redirect Parameter",
            SUSPICIOUS_REDIRECT_PARAM,
            "Contains a redirect parameter capable of forwarding users to an untrusted third-party site.",
        )

    suspicious_ext = _detect_suspicious_extension(parsed.path or "")
    if suspicious_ext and not is_known_safe:
        add_signal(
            "Suspicious File Extension",
            SUSPICIOUS_FILE_EXTENSION,
            f"Points directly to a high-risk file extension ('{suspicious_ext}') commonly abused in malware or phishing kits.",
        )

    live_redirect_info: Dict[str, Any] = {"checked": False, "hops": 0, "final_url": candidate}
    if check_live and not is_known_safe:
        live_redirect_info = _inspect_live_redirects(candidate)
        if live_redirect_info.get("checked") and live_redirect_info.get("hops", 0) >= 2:
            hops = live_redirect_info["hops"]
            add_signal(
                "Multiple Live Redirects",
                MULTIPLE_REDIRECT_CHAIN,
                f"Live inspection observed {hops} HTTP redirect hops ending at {live_redirect_info.get('final_url')}.",
            )

    if not breakdown and not is_known_safe and hostname:
        safe_signals.append("No structural or lexical phishing indicators found in the URL.")

    final_score = min(total_points, MAX_RISK_SCORE)
    verdict = _get_verdict(final_score)

    domain_intelligence = {
        "domain": hostname or registered_domain,
        "registered_domain": registered_domain or "N/A",
        "subdomains": subdomain_labels,
        "subdomain_count": len(subdomain_labels),
        "tld": f".{suffix}" if suffix else "N/A",
        "https": scheme == "https",
        "ip_address_used": is_ip,
        "shortener_detected": is_shortener,
        "typosquatting_detected": bool(spoofed_brand),
        "typosquatted_brand": spoofed_brand,
        "suspicious_keywords": matched_keywords,
        "file_extension": suspicious_ext,
        "parameter_count": param_count,
        "encoded_sequences": encoded_count,
        "redirect_detected": has_redirect_param or live_redirect_info.get("hops", 0) > 0,
        "live_redirect_info": live_redirect_info,
        "domain_age": "WHOIS lookup unavailable in offline mode",
        "risk_level": verdict,
    }

    return {
        "score": final_score,
        "verdict": verdict,
        "risk_reasons": risk_reasons,
        "safe_signals": safe_signals,
        "breakdown": breakdown,
        "domain_intelligence": domain_intelligence,
    }
