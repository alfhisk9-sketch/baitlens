"""
core/email_forensics.py

Forensic .eml email header, authentication (SPF/DKIM/DMARC), spoofing,
brand impersonation, and body link analyzer for BaitLens Phase 2.
"""

from email import policy
from email.parser import BytesParser, Parser
from email.utils import parseaddr
import re
from typing import Any, Dict, List, Optional, Tuple, Union
from urllib.parse import urlparse

import tldextract

from config.rules import MAX_RISK_SCORE, TRUSTED_BRAND_DOMAINS, TRUSTED_BRANDS
from core.advisor import generate_recommendations
from core.input_parser import extract_urls
from core.message_analyzer import analyze_message
from core.scoring_engine import (
    calculate_confidence,
    clamp_score,
    classify_threat,
    get_severity,
    get_verdict,
)
from core.url_analyzer import analyze_url

MAX_EMAIL_SIZE_BYTES = 5 * 1024 * 1024  # 5 MB safety limit
_TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())

_HTML_TAG_RE = re.compile(r"<[^>]+>")
_HTML_ANCHOR_RE = re.compile(
    r'<a\s+[^>]*href=["\']([^"\']+)["\'][^>]*>(.*?)</a>',
    re.IGNORECASE | re.DOTALL,
)


def _extract_address_info(header_value: str) -> Dict[str, str]:
    """Parse display name, email address, and registered domain from a header."""
    display_name, addr = parseaddr(header_value or "")
    addr = addr.strip().lower()
    domain = addr.split("@", 1)[1] if "@" in addr else ""
    registered = ""
    if domain:
        ext = _TLD_EXTRACTOR(domain)
        registered = f"{ext.domain.lower()}.{ext.suffix.lower()}" if ext.domain and ext.suffix else domain
    return {
        "raw": (header_value or "").strip(),
        "display_name": display_name.strip(),
        "address": addr,
        "domain": domain,
        "registered_domain": registered,
    }


def _parse_auth_results(msg: Any) -> Dict[str, str]:
    """Extract SPF, DKIM, and DMARC statuses from email authentication headers."""
    auth_headers = msg.get_all("Authentication-Results", []) or []
    received_spf = msg.get_all("Received-SPF", []) or []
    has_dkim_sig = bool(msg.get("DKIM-Signature"))

    combined_auth = " ".join(str(h) for h in auth_headers).lower()
    combined_spf = " ".join(str(h) for h in received_spf).lower()

    def find_proto(proto: str, source: str) -> str:
        match = re.search(rf"\b{proto}=(pass|fail|softfail|neutral|none|permerror|temperror)\b", source)
        return match.group(1) if match else ""

    spf_status = find_proto("spf", combined_auth)
    if not spf_status and combined_spf:
        spf_match = re.search(r"^\s*(pass|fail|softfail|neutral|none)", combined_spf)
        if spf_match:
            spf_status = spf_match.group(1)
    if not spf_status:
        spf_status = "missing"

    dkim_status = find_proto("dkim", combined_auth)
    if not dkim_status:
        dkim_status = "present_unverified" if has_dkim_sig else "missing"

    dmarc_status = find_proto("dmarc", combined_auth) or "missing"

    return {
        "spf": spf_status,
        "dkim": dkim_status,
        "dmarc": dmarc_status,
    }


def _extract_body_and_html_links(msg: Any) -> Tuple[str, str, List[Tuple[str, str]]]:
    """
    Safely extract plain-text body, raw HTML body (if any), and
    href-vs-visible-text mismatches from HTML anchor tags.
    """
    plain_parts: List[str] = []
    html_parts: List[str] = []

    if msg.is_multipart():
        for part in msg.walk():
            if part.get_content_disposition() == "attachment":
                continue
            ctype = part.get_content_type()
            try:
                content = part.get_content()
            except Exception:
                payload = part.get_payload(decode=True) or b""
                content = payload.decode("utf-8", errors="replace")
            if not isinstance(content, str):
                continue
            if ctype == "text/plain":
                plain_parts.append(content)
            elif ctype == "text/html":
                html_parts.append(content)
    else:
        ctype = msg.get_content_type()
        try:
            content = msg.get_content()
        except Exception:
            payload = msg.get_payload(decode=True) or b""
            content = payload.decode("utf-8", errors="replace")
        if isinstance(content, str):
            if ctype == "text/html":
                html_parts.append(content)
            else:
                plain_parts.append(content)

    html_combined = "\n".join(html_parts)
    mismatched_links: List[Tuple[str, str]] = []
    for href, anchor_html in _HTML_ANCHOR_RE.findall(html_combined):
        visible = _HTML_TAG_RE.sub("", anchor_html).strip()
        if re.match(r"^(?:https?://|www\.)", visible, re.IGNORECASE):
            href_host = (urlparse(href).hostname or "").lower()
            vis_candidate = visible if "://" in visible else f"https://{visible}"
            vis_host = (urlparse(vis_candidate).hostname or "").lower()
            if href_host and vis_host and href_host != vis_host:
                mismatched_links.append((visible, href))

    plain_text = "\n".join(plain_parts).strip()
    if not plain_text and html_combined:
        plain_text = _HTML_TAG_RE.sub(" ", html_combined)
        plain_text = re.sub(r"\s+", " ", plain_text).strip()

    return plain_text, html_combined, mismatched_links


def analyze_email(raw_eml: Union[bytes, str]) -> Dict[str, Any]:
    """
    Parse and forensically analyze an .eml email message.

    Evaluates SPF, DKIM, DMARC, From/Reply-To/Return-Path consistency,
    header anomalies, display-name brand impersonation, HTML anchor spoofing,
    embedded URLs, and body phishing tactics.
    """
    if isinstance(raw_eml, str):
        raw_bytes = raw_eml.encode("utf-8", errors="replace")
    elif isinstance(raw_eml, (bytes, bytearray)):
        raw_bytes = bytes(raw_eml)
    else:
        raise ValueError("Email input must be bytes or string.")

    if not raw_bytes.strip():
        raise ValueError("Uploaded email file is empty.")
    if len(raw_bytes) > MAX_EMAIL_SIZE_BYTES:
        raise ValueError("Uploaded email exceeds the 5 MB analysis limit.")

    try:
        msg = BytesParser(policy=policy.default).parsebytes(raw_bytes)
    except Exception:
        msg = Parser(policy=policy.default).parsestr(raw_bytes.decode("utf-8", errors="replace"))

    from_info = _extract_address_info(str(msg.get("From", "")))
    reply_to_info = _extract_address_info(str(msg.get("Reply-To", "")))
    return_path_info = _extract_address_info(str(msg.get("Return-Path", "")))
    subject = str(msg.get("Subject", "")).strip()
    date_header = str(msg.get("Date", "")).strip()
    message_id = str(msg.get("Message-ID", "")).strip()

    auth_results = _parse_auth_results(msg)
    body_text, html_raw, mismatched_links = _extract_body_and_html_links(msg)

    raw_urls_in_html = [href for _, href in _HTML_ANCHOR_RE.findall(html_raw)]
    extracted_urls = list(
        dict.fromkeys(
            extract_urls(f"{subject}\n{body_text}")
            + [u for u in raw_urls_in_html if u.lower().startswith(("http://", "https://"))]
        )
    )

    breakdown: List[Dict[str, Any]] = []
    risk_reasons: List[str] = []
    safe_signals: List[str] = []
    spoofing_indicators: List[str] = []
    header_anomalies: List[str] = []
    total_points = 0

    def add_finding(signal: str, points: int, reason: str, spoof: bool = False, anomaly: bool = False) -> None:
        nonlocal total_points
        total_points += points
        breakdown.append({"signal": signal, "points": points})
        risk_reasons.append(reason)
        if spoof:
            spoofing_indicators.append(reason)
        if anomaly:
            header_anomalies.append(reason)

    # 1. Authentication checks (SPF, DKIM, DMARC)
    for proto, label in (("spf", "SPF"), ("dkim", "DKIM"), ("dmarc", "DMARC")):
        status = auth_results[proto]
        if status in {"fail", "softfail"}:
            add_finding(
                f"{label} Failure",
                25,
                f"Email authentication {label} reported '{status}', indicating potential sender spoofing.",
                spoof=True,
            )
        elif status == "pass":
            safe_signals.append(f"{label} authentication passed.")
        elif status in {"none", "missing"}:
            add_finding(
                f"Missing {label} Verification",
                10,
                f"No passing {label} authentication record found in headers.",
                anomaly=True,
            )

    # 2. Header alignment checks (From vs Reply-To / Return-Path)
    if not from_info["address"]:
        add_finding("Missing From Address", 20, "Email lacks a valid From header address.", anomaly=True)

    if reply_to_info["registered_domain"] and from_info["registered_domain"]:
        if reply_to_info["registered_domain"] != from_info["registered_domain"]:
            add_finding(
                "Reply-To Domain Mismatch",
                20,
                f"Reply-To domain '{reply_to_info['registered_domain']}' differs from From domain '{from_info['registered_domain']}'.",
                spoof=True,
                anomaly=True,
            )

    if return_path_info["registered_domain"] and from_info["registered_domain"]:
        if return_path_info["registered_domain"] != from_info["registered_domain"]:
            add_finding(
                "Return-Path Domain Mismatch",
                15,
                f"Return-Path domain '{return_path_info['registered_domain']}' differs from From domain '{from_info['registered_domain']}'.",
                spoof=True,
                anomaly=True,
            )

    if not date_header or not message_id:
        add_finding(
            "Incomplete Standard Headers",
            10,
            "Missing standard Date or Message-ID header, often seen in crafted phishing templates.",
            anomaly=True,
        )

    # 3. Display name brand impersonation
    display_lower = from_info["display_name"].lower()
    impersonated_brand: Optional[str] = None
    for brand in TRUSTED_BRANDS:
        if re.search(r"\b" + re.escape(brand.lower()) + r"\b", display_lower):
            official_domains = TRUSTED_BRAND_DOMAINS.get(brand, ())
            if from_info["registered_domain"] and from_info["registered_domain"] not in official_domains:
                impersonated_brand = brand
                add_finding(
                    "Sender Brand Impersonation",
                    25,
                    f"Display name claims '{brand}' while sending from unofficial domain '{from_info['registered_domain']}'.",
                    spoof=True,
                )
                break

    # 4. HTML link spoofing (<a href="evil">https://trusted.com</a>)
    if mismatched_links:
        vis, href = mismatched_links[0]
        add_finding(
            "HTML Anchor Link Spoofing",
            25,
            f"HTML link displays '{vis}' but actually points to '{href}'.",
            spoof=True,
        )

    # 5. Body message & embedded URL heuristics
    msg_analysis = analyze_message(f"{subject}\n{body_text}", urls=extracted_urls)
    for item in msg_analysis.get("breakdown", []):
        breakdown.append(item)
        total_points += int(item.get("points", 0))
    risk_reasons.extend(msg_analysis.get("risk_reasons", []))

    highest_url_result: Optional[Dict[str, Any]] = None
    if extracted_urls:
        url_results = [analyze_url(u) for u in extracted_urls]
        highest_url_result = max(url_results, key=lambda r: r.get("score", 0))
        if highest_url_result.get("score", 0) > 0:
            for item in highest_url_result.get("breakdown", []):
                breakdown.append(item)
                total_points += int(item.get("points", 0))
            risk_reasons.extend(highest_url_result.get("risk_reasons", []))

    # Deduplicate reasons cleanly while preserving order
    unique_reasons = list(dict.fromkeys(risk_reasons))
    final_score = clamp_score(min(total_points, MAX_RISK_SCORE))
    verdict = get_verdict(final_score)
    tactics = list(msg_analysis.get("tactics", []))
    threat_category = classify_threat(final_score, breakdown, tactics=tactics)
    if impersonated_brand and final_score >= 41:
        threat_category = "Brand Impersonation"
    elif spoofing_indicators and threat_category == "Social Engineering":
        threat_category = "Phishing"

    confidence = calculate_confidence(final_score, breakdown, tactics=tactics, safe_signals=safe_signals)
    severity = get_severity(final_score)
    recommendations = generate_recommendations(unique_reasons)

    return {
        "score": final_score,
        "verdict": verdict,
        "confidence": confidence,
        "threat_category": threat_category,
        "severity": severity,
        "authentication_results": auth_results,
        "header_analysis": {
            "subject": subject or "(No Subject)",
            "from": from_info,
            "reply_to": reply_to_info,
            "return_path": return_path_info,
            "date": date_header or "Missing",
            "message_id": message_id or "Missing",
            "anomalies": header_anomalies,
        },
        "spoofing_indicators": spoofing_indicators,
        "impersonated_brand": impersonated_brand,
        "mismatched_html_links": mismatched_links,
        "extracted_urls": extracted_urls,
        "highest_url_result": highest_url_result,
        "tactics": tactics,
        "matched_keywords": list(msg_analysis.get("matched_keywords", [])),
        "body_preview": body_text[:600],
        "breakdown": breakdown,
        "risk_reasons": unique_reasons,
        "safe_signals": safe_signals,
        "recommendations": recommendations,
    }
