"""
core/input_parser.py

Input parsing and URL extraction utilities for BaitLens.
"""

import re
from typing import Any, Dict, List
from urllib.parse import urlparse, urlunparse

import validators

_URL_PATTERN = re.compile(
    r"(?:https?://|www\.)[^\s<>\"'{}|\\^`\[\]]+",
    re.IGNORECASE,
)

_TRAILING_PUNCTUATION = ".,;:!?'\""


def _coerce_to_str(text: Any) -> str:
    """Safely convert arbitrary input to a string."""
    if text is None:
        return ""
    if isinstance(text, str):
        return text
    return str(text)


def _strip_trailing_punctuation(candidate: str) -> str:
    """Strip trailing sentence punctuation and unmatched closing parentheses."""
    cleaned = candidate.rstrip(_TRAILING_PUNCTUATION)
    while cleaned.endswith(")") and cleaned.count(")") > cleaned.count("("):
        cleaned = cleaned[:-1].rstrip(_TRAILING_PUNCTUATION)
    return cleaned


def _normalize_url_candidate(candidate: str) -> str:
    """Normalize a URL candidate and prepend an HTTPS scheme for www. hosts."""
    cleaned = _strip_trailing_punctuation(candidate.strip())
    if not cleaned:
        return ""

    if cleaned.lower().startswith("www."):
        cleaned = f"https://{cleaned}"

    try:
        parsed = urlparse(cleaned)
    except ValueError:
        return ""

    if not parsed.scheme or not parsed.netloc:
        return ""

    return urlunparse(
        (
            parsed.scheme.lower(),
            parsed.netloc,
            parsed.path,
            parsed.params,
            parsed.query,
            parsed.fragment,
        )
    )


def _is_valid_normalized_url(url: str) -> bool:
    """Validate a normalized URL using urlparse and validators.url."""
    if not url or any(ch.isspace() for ch in url):
        return False

    try:
        parsed = urlparse(url)
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
            return False
        return bool(validators.url(url))
    except Exception:
        return False


def normalize_text(text: Any) -> str:
    """
    Normalize line breaks and strip leading and trailing whitespace.

    Args:
        text: Raw user input.

    Returns:
        Cleaned string with Unix-style newlines.
    """
    raw = _coerce_to_str(text)
    normalized_breaks = raw.replace("\r\n", "\n").replace("\r", "\n")
    return normalized_breaks.strip()


def extract_urls(text: Any) -> List[str]:
    """
    Extract unique, valid URLs from text while preserving first-seen order.

    Supports HTTP, HTTPS, and bare www.-prefixed URLs. URLs starting with
    www. are automatically converted to use the HTTPS scheme.

    Args:
        text: Input text that may contain embedded URLs.

    Returns:
        Deduplicated list of normalized, valid URLs.
    """
    cleaned_text = normalize_text(text)
    if not cleaned_text:
        return []

    unique_urls: List[str] = []
    seen = set()

    for match in _URL_PATTERN.finditer(cleaned_text):
        normalized = _normalize_url_candidate(match.group(0))
        if not normalized or not _is_valid_normalized_url(normalized):
            continue
        if normalized not in seen:
            seen.add(normalized)
            unique_urls.append(normalized)

    return unique_urls


def is_url_input(text: Any) -> bool:
    """
    Determine whether the entire input is a single valid URL.

    Args:
        text: Raw or normalized user input.

    Returns:
        True if the entire input is a valid URL, False otherwise.
    """
    cleaned_text = normalize_text(text)
    if not cleaned_text or any(ch.isspace() for ch in cleaned_text):
        return False

    candidate = cleaned_text
    if candidate.lower().startswith("www."):
        candidate = f"https://{candidate}"

    try:
        if not validators.url(candidate):
            return False
        parsed = urlparse(candidate)
        return parsed.scheme.lower() in {"http", "https"} and bool(parsed.netloc)
    except Exception:
        return False


def classify_input(text: Any) -> str:
    """
    Classify user input as 'empty', 'url', 'message_with_urls', or 'message'.

    Args:
        text: Raw user input.

    Returns:
        Input classification string.
    """
    cleaned_text = normalize_text(text)
    if not cleaned_text:
        return "empty"

    if is_url_input(cleaned_text):
        return "url"

    if extract_urls(cleaned_text):
        return "message_with_urls"

    return "message"


def parse_input(text: Any) -> Dict[str, Any]:
    """
    Parse raw user input into structured metadata and extracted URLs.

    Args:
        text: Raw user input.

    Returns:
        Dictionary with raw_input, normalized_input, input_type, urls,
        and url_count.
    """
    raw_input = _coerce_to_str(text)
    normalized_input = normalize_text(raw_input)
    input_type = classify_input(normalized_input)

    if input_type == "empty":
        urls: List[str] = []
    elif input_type == "url":
        normalized_single = _normalize_url_candidate(normalized_input)
        urls = [normalized_single] if normalized_single else extract_urls(normalized_input)
    else:
        urls = extract_urls(normalized_input)

    return {
        "raw_input": raw_input,
        "normalized_input": normalized_input,
        "input_type": input_type,
        "urls": urls,
        "url_count": len(urls),
    }
