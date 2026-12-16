"""
ui/components.py

Reusable SaaS cybersecurity UI components, circular risk meter,
timelines, analytics dashboard, awareness center, and team cards for BaitLens.
"""

import html
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

import pandas as pd
import streamlit as st

from ui.icons import svg_icon

ASSETS_DIR = Path(__file__).resolve().parent.parent / "assets"

TEAM_NAME = "BaitLens Development Team"

TEAM_MEMBERS: List[Dict[str, Any]] = [
    {
        "name": "Shaik Samadani Basheer Alfhi",
        "initials": "SB",
        "focus": "Architecture & Core Engineering",
        "contributions": [
            "Project Architecture",
            "Threat Detection Logic",
            "Streamlit Development",
            "Testing & Integration",
            "GitHub Repository Management",
        ],
    },
    {
        "name": "Rabbani",
        "initials": "RB",
        "focus": "Threat Research & Data",
        "contributions": [
            "Research & Requirement Analysis",
            "Scam and Phishing Data Collection",
            "Testing Support",
        ],
    },
    {
        "name": "Krishna",
        "initials": "KR",
        "focus": "Documentation & Presentation",
        "contributions": [
            "Documentation",
            "Presentation Preparation",
            "UI Feedback",
        ],
    },
    {
        "name": "Tarun Sai",
        "initials": "TS",
        "focus": "Validation & QA",
        "contributions": [
            "Feature Validation",
            "Sample Dataset Collection",
            "Functional Testing",
        ],
    },
    {
        "name": "Akhil",
        "initials": "AK",
        "focus": "Awareness & Demo Support",
        "contributions": [
            "Security Awareness Content",
            "Report Review",
            "Demo Preparation Support",
        ],
    },
]

_VERDICT_VISUALS: Dict[str, Dict[str, str]] = {
    "Safe": {
        "icon": "shield",
        "color": "#10B981",
        "bg": "rgba(16, 185, 129, 0.16)",
        "border": "rgba(16, 185, 129, 0.45)",
    },
    "Low Risk": {
        "icon": "info",
        "color": "#EAB308",
        "bg": "rgba(234, 179, 8, 0.16)",
        "border": "rgba(234, 179, 8, 0.45)",
    },
    "Suspicious": {
        "icon": "warning",
        "color": "#F97316",
        "bg": "rgba(249, 115, 22, 0.16)",
        "border": "rgba(249, 115, 22, 0.45)",
    },
    "High Risk": {
        "icon": "warning",
        "color": "#EF4444",
        "bg": "rgba(239, 68, 68, 0.16)",
        "border": "rgba(239, 68, 68, 0.45)",
    },
    "Likely Scam": {
        "icon": "lock",
        "color": "#991B1B",
        "accent": "#F87171",
        "bg": "rgba(153, 27, 27, 0.28)",
        "border": "rgba(220, 38, 38, 0.60)",
    },
}


def render_section_heading(icon_name: str, title: str, color: str = "#38BDF8") -> None:
    """Render a consistent section heading paired with an inline SVG icon."""
    st.markdown(
        f'<div class="section-heading">{svg_icon(icon_name, 20, color)}<span>{html.escape(title)}</span></div>',
        unsafe_allow_html=True,
    )


def get_verdict_style(verdict: str, score: int = 0) -> Dict[str, str]:
    """Return display colors and icon metadata mapped to score risk levels."""
    if score <= 20:
        return _VERDICT_VISUALS["Safe"]
    if score <= 40:
        return _VERDICT_VISUALS["Low Risk"]
    if score <= 60:
        return _VERDICT_VISUALS["Suspicious"]
    if score <= 80:
        return _VERDICT_VISUALS["High Risk"]
    return _VERDICT_VISUALS["Likely Scam"]


def render_hero_section(
    on_analyze_url: Callable[[], None],
    on_analyze_message: Callable[[], None],
) -> None:
    """Render the two-column SaaS hero header with illustration and CTA buttons."""
    col_left, col_right = st.columns([1.25, 1], gap="large")

    with col_left:
        st.markdown(
            f"""
            <div class="hero-left-card">
                <div class="hero-eyebrow">
                    {svg_icon("shield", 14, "#38BDF8")}
                    <span>Cybersecurity Threat Intelligence</span>
                </div>
                <h1 class="hero-brand">BAITLENS</h1>
                <div class="hero-tagline">See the bait before you click.</div>
                <div class="hero-subheadline">Explainable Phishing &amp; Scam Detection Platform</div>
                <p class="hero-desc">
                    Analyze suspicious URLs and messages, understand cybersecurity risks,
                    and receive actionable security guidance.
                </p>
            </div>
            """,
            unsafe_allow_html=True,
        )
        btn_col1, btn_col2 = st.columns(2)
        with btn_col1:
            st.button(
                "Analyze URL",
                type="primary",
                on_click=on_analyze_url,
                key="hero_analyze_url_btn",
                width="stretch",
            )
        with btn_col2:
            st.button(
                "Analyze Message",
                on_click=on_analyze_message,
                key="hero_analyze_msg_btn",
                width="stretch",
            )

    with col_right:
        hero_img = ASSETS_DIR / "hero-cybersecurity.webp"
        if hero_img.exists():
            st.image(str(hero_img), width="stretch")


def render_cyber_risk_meter(results: Dict[str, Any]) -> None:
    """Render the circular CSS Cyber Risk Meter and 4 KPI summary cards."""
    score = max(0, min(100, int(results.get("score", 0))))
    verdict = str(results.get("verdict", "Safe"))
    confidence = int(results.get("confidence", 80))
    category = html.escape(str(results.get("threat_category", "Safe")))
    severity = html.escape(str(results.get("severity", "Low")))

    style = get_verdict_style(verdict, score=score)
    ring_color = style["color"]
    text_color = style.get("accent", ring_color)
    degrees = int(round((score / 100) * 360))
    fill_width = max(4, score) if score > 0 else 2

    st.markdown(
        f"""
        <div class="risk-meter-card" style="border: 1px solid {style['border']};">
            <div class="circular-gauge"
                 style="background: conic-gradient({ring_color} {degrees}deg, rgba(30, 41, 59, 0.9) {degrees}deg 360deg); box-shadow: 0 0 28px {ring_color}44, 0 0 12px rgba(0, 0, 0, 0.5);">
                <div class="circular-gauge-core">
                    <div class="gauge-score-num" style="color: {text_color};">{score}</div>
                    <div class="gauge-score-sub">of 100</div>
                </div>
            </div>
            <div class="risk-meter-meta">
                <div class="kpi-label">Cyber Risk Meter</div>
                <div class="risk-verdict-pill"
                     style="background: {style['bg']}; color: {text_color}; border: 1px solid {style['border']};">
                    {svg_icon(style['icon'], 17, text_color)}
                    <span>{html.escape(verdict)} — {score}/100</span>
                </div>
                <div style="color: #CBD5E1; font-size: 0.9rem; margin-bottom: 0.35rem;">
                    Threat Classification: <strong>{category}</strong> &middot;
                    Confidence: <strong>{confidence}%</strong> &middot;
                    Severity: <strong>{severity}</strong>
                </div>
                <div class="meter-track">
                    <div class="meter-fill" style="width: {fill_width}%; background: {ring_color};"></div>
                </div>
            </div>
        </div>

        <div class="kpi-grid">
            <div class="kpi-card">
                <div class="kpi-label">Risk Score</div>
                <div class="kpi-value" style="color: {text_color};">{score} / 100</div>
            </div>
            <div class="kpi-card">
                <div class="kpi-label">Confidence Score</div>
                <div class="kpi-value" style="color: #38BDF8;">{confidence}%</div>
            </div>
            <div class="kpi-card">
                <div class="kpi-label">Threat Classification</div>
                <div class="kpi-value">{category}</div>
            </div>
            <div class="kpi-card">
                <div class="kpi-label">Severity Level</div>
                <div class="kpi-value">{severity}</div>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_threat_timeline(breakdown: List[Dict[str, Any]], final_score: int) -> None:
    """Render the visual 'Why This Was Flagged' stacked analysis timeline."""
    render_section_heading("chart", "Why This Was Flagged — Threat Timeline")
    if not breakdown:
        st.markdown(
            f"""
            <div class="glass-card">
                {svg_icon("check", 16, "#10B981")}
                <strong style="margin-left: 0.4rem;">No Risk Triggers Fired</strong> — All evaluated indicators remained within safe baselines.
            </div>
            """,
            unsafe_allow_html=True,
        )
        return

    steps_html: List[str] = []
    for idx, item in enumerate(breakdown, start=1):
        points = int(item.get("points", 0))
        signal = html.escape(str(item.get("signal", "Unknown Signal")))
        steps_html.append(
            f"""
            <div class="timeline-step">
                <span class="timeline-points">+{points}</span>
                <span>Step {idx}: {signal}</span>
            </div>
            """
        )

    steps_html.append(
        f"""
        <div class="timeline-final">
            <span>Final Computed Risk Score</span>
            <span>{final_score} / 100</span>
        </div>
        """
    )

    st.markdown("".join(steps_html), unsafe_allow_html=True)


def render_domain_intelligence(domain_info: Dict[str, Any]) -> None:
    """Render the Domain Intelligence Panel for URL scans."""
    if not domain_info:
        return

    render_section_heading("link", "Domain Intelligence")
    https_status = "Yes (Encrypted)" if domain_info.get("https") else "No (Unencrypted HTTP)"
    ip_used = "Yes" if domain_info.get("ip_address_used") else "No"
    shortener = "Detected" if domain_info.get("shortener_detected") else "No"
    typosquat = (
        f"Detected ({domain_info.get('typosquatted_brand')})"
        if domain_info.get("typosquatting_detected")
        else "None"
    )
    keywords = ", ".join(domain_info.get("suspicious_keywords") or []) or "None"
    ext_val = domain_info.get("file_extension") or "None"

    fields = [
        ("Domain", str(domain_info.get("domain", "N/A"))),
        ("Registered Domain", str(domain_info.get("registered_domain", "N/A"))),
        ("TLD", str(domain_info.get("tld", "N/A"))),
        ("Risk Level", str(domain_info.get("risk_level", "N/A"))),
        ("HTTPS Status", https_status),
        ("Subdomains", str(domain_info.get("subdomain_count", 0))),
        ("IP Address Usage", ip_used),
        ("Shortener Detection", shortener),
        ("Typosquatting", typosquat),
        ("Suspicious Keywords", keywords),
        ("Query Parameters", str(domain_info.get("parameter_count", 0))),
        ("Encoded Sequences", str(domain_info.get("encoded_sequences", 0))),
        ("File Extension", str(ext_val)),
        ("Domain Age", str(domain_info.get("domain_age", "Unavailable"))),
    ]

    cards = [
        f"""
        <div class="domain-item">
            <div class="domain-key">{html.escape(label)}</div>
            <div class="domain-val">{html.escape(value)}</div>
        </div>
        """
        for label, value in fields
    ]
    st.markdown(f'<div class="domain-grid">{"".join(cards)}</div>', unsafe_allow_html=True)


def render_social_engineering_tactics(tactics: List[str]) -> None:
    """Render detected social-engineering tactics as warning badges."""
    render_section_heading("warning", "Social Engineering Tactics", "#F59E0B")
    if not tactics:
        st.info("No manipulative social-engineering tactics detected.")
        return

    chips = "".join(
        f'<span class="tactic-chip">{svg_icon("warning", 13, "#FCD34D")} {html.escape(tactic)}</span>'
        for tactic in tactics
    )
    st.markdown(f'<div class="glass-card">{chips}</div>', unsafe_allow_html=True)


def render_suspicious_keywords(keywords: List[str]) -> None:
    """Render suspicious keywords detected in a message."""
    render_section_heading("search", "Suspicious Keywords", "#F87171")
    if not keywords:
        st.info("No suspicious scam keywords matched in the message.")
        return

    chips = "".join(
        f'<span class="keyword-chip">{html.escape(kw)}</span>'
        for kw in keywords
    )
    st.markdown(f'<div class="glass-card">{chips}</div>', unsafe_allow_html=True)


def render_ai_explanation_panel(results: Dict[str, Any]) -> None:
    """Render hybrid scoring weights, AI provider status, and explainable evidence snippets."""
    mode = results.get("mode", "heuristic_only")
    comp = results.get("component_scores") or {}
    ai_res = results.get("ai_results") or {}
    evidence = results.get("evidence") or []

    render_section_heading("shield", "Hybrid AI & Explainable Evidence", "#A78BFA")

    ai_active = bool(ai_res.get("ai_enabled"))
    provider = str(ai_res.get("provider", "none")).replace("_", " ").title()
    ai_val = f"{comp.get('ai_score')}/100" if comp.get("ai_score") is not None else "Offline"
    heur_val = f"{comp.get('heuristic_score', results.get('score', 0))}/100"
    intel_val = f"{comp.get('threat_intel_score', 0)}/100"

    status_note = (
        f"Active Provider: {provider} (40% AI + 40% Heuristics + 20% Threat Intel)"
        if ai_active
        else "AI Provider Not Configured — Running Heuristic + Threat Intel Fallback (configure .env to enable AI)"
    )

    st.markdown(
        f"""
        <div class="glass-card">
            <div class="kpi-label">Hybrid Detection Mode ({html.escape(mode)})</div>
            <div style="color: #E2E8F0; font-size: 0.92rem; margin-bottom: 0.75rem;">
                {html.escape(status_note)}
            </div>
            <div class="domain-grid">
                <div class="domain-item">
                    <div class="domain-key">AI Analysis (40%)</div>
                    <div class="domain-val">{html.escape(ai_val)}</div>
                </div>
                <div class="domain-item">
                    <div class="domain-key">Existing Heuristics (40%)</div>
                    <div class="domain-val">{html.escape(heur_val)}</div>
                </div>
                <div class="domain-item">
                    <div class="domain-key">Threat Intelligence (20%)</div>
                    <div class="domain-val">{html.escape(intel_val)}</div>
                </div>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    if evidence:
        items_html = "".join(
            f"""
            <div class="timeline-step" style="border-left-color: #A78BFA;">
                <div>
                    <div style="font-weight: 700; color: #F8FAFC;">
                        {html.escape(str(ev.get("tactic", "Indicator")))}
                    </div>
                    <div style="color: #FCD34D; font-family: 'JetBrains Mono', monospace; font-size: 0.84rem; margin: 0.2rem 0;">
                        &ldquo;{html.escape(str(ev.get("snippet", "")))}&rdquo;
                    </div>
                    <div style="color: #CBD5E1; font-size: 0.87rem;">
                        {html.escape(str(ev.get("explanation", "")))}
                    </div>
                </div>
            </div>
            """
            for ev in evidence
        )
        st.markdown(items_html, unsafe_allow_html=True)


def render_email_forensics_results(email_res: Dict[str, Any]) -> None:
    """Render Email Forensics authentication, header analysis, and verdict panels."""
    render_cyber_risk_meter(email_res)

    auth = email_res.get("authentication_results") or {}
    render_section_heading("lock", "Email Authentication Results (SPF / DKIM / DMARC)")

    def auth_color(val: str) -> str:
        low = val.lower()
        if low == "pass":
            return "#10B981"
        if low in {"fail", "softfail"}:
            return "#EF4444"
        return "#F59E0B"

    auth_cards = "".join(
        f"""
        <div class="domain-item">
            <div class="domain-key">{proto.upper()}</div>
            <div class="domain-val" style="color: {auth_color(str(auth.get(proto, 'missing')))}; font-weight: 700;">
                {html.escape(str(auth.get(proto, 'missing')).upper())}
            </div>
        </div>
        """
        for proto in ("spf", "dkim", "dmarc")
    )
    st.markdown(f'<div class="domain-grid">{auth_cards}</div>', unsafe_allow_html=True)

    headers = email_res.get("header_analysis") or {}
    from_info = headers.get("from") or {}
    reply_info = headers.get("reply_to") or {}
    ret_info = headers.get("return_path") or {}

    render_section_heading("mail", "Header Analysis")
    header_fields = [
        ("Subject", str(headers.get("subject", "(No Subject)"))),
        ("From", str(from_info.get("raw") or from_info.get("address") or "Missing")),
        ("Reply-To", str(reply_info.get("raw") or reply_info.get("address") or "Not Set")),
        ("Return-Path", str(ret_info.get("raw") or ret_info.get("address") or "Not Set")),
        ("Date", str(headers.get("date", "Missing"))),
        ("Message-ID", str(headers.get("message_id", "Missing"))),
    ]
    h_cards = "".join(
        f"""
        <div class="domain-item">
            <div class="domain-key">{html.escape(label)}</div>
            <div class="domain-val">{html.escape(value)}</div>
        </div>
        """
        for label, value in header_fields
    )
    st.markdown(f'<div class="domain-grid">{h_cards}</div>', unsafe_allow_html=True)

    spoofs = email_res.get("spoofing_indicators") or []
    if spoofs:
        spoof_html = "".join(
            f'<div class="timeline-step" style="border-left-color: #EF4444;"><span>{html.escape(s)}</span></div>'
            for s in spoofs
        )
        render_section_heading("warning", "Spoofing & Impersonation Alerts", "#EF4444")
        st.markdown(spoof_html, unsafe_allow_html=True)


def render_threat_dashboard(
    history: List[Dict[str, Any]],
    db_summary: Optional[Dict[str, Any]] = None,
    daily_counts: Optional[List[Dict[str, Any]]] = None,
    top_categories: Optional[List[Dict[str, Any]]] = None,
    high_risk_incidents: Optional[List[Dict[str, Any]]] = None,
) -> None:
    """Render Dashboard V2: historical SQLite + active session Threat Intelligence."""
    header_col, img_col = st.columns([1.4, 1], gap="large")
    with header_col:
        render_section_heading("chart", "Threat Intelligence Dashboard V2")
        st.markdown(
            """
            <div class="workspace-banner">
                <p style="margin: 0; color: #CBD5E1; line-height: 1.55;">
                    Persistent SQLite threat intelligence and real-time cybersecurity
                    monitoring across URLs, messages, and forensic .eml email scans.
                </p>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with img_col:
        dash_img = ASSETS_DIR / "threat-dashboard.webp"
        if dash_img.exists():
            st.image(str(dash_img), width="stretch")

    if not history:
        st.info(
            "No scans recorded yet. Analyze a URL, message, or .eml email to populate "
            "Threat Trends, Top Scam Categories, Daily Scan Counts, and High-Risk Incidents."
        )
        return

    df = pd.DataFrame(history)
    type_col = "input_type" if "input_type" in df.columns else "scan_type"
    total_scans = int(db_summary.get("total_scans", len(df))) if db_summary else len(df)
    urls_analyzed = int(db_summary.get("urls_analyzed", (df[type_col] == "URL").sum())) if db_summary else int((df[type_col] == "URL").sum())
    messages_analyzed = int(db_summary.get("messages_analyzed", (df[type_col] == "Message").sum())) if db_summary else int((df[type_col] == "Message").sum())
    emails_analyzed = int(db_summary.get("emails_analyzed", (df[type_col] == "Email").sum())) if db_summary else int((df[type_col] == "Email").sum())
    high_risk_count = int(db_summary.get("high_risk_count", (df["score"] >= 61).sum())) if db_summary else int((df["score"] >= 61).sum())
    avg_score = db_summary.get("average_score", round(float(df["score"].mean()), 1)) if db_summary else round(float(df["score"].mean()), 1)
    top_cat = db_summary.get("top_category") if db_summary else str(df["threat_category"].mode().iloc[0])

    st.markdown(
        f"""
        <div class="kpi-grid">
            <div class="kpi-card">
                <div class="kpi-label">Total Scans</div>
                <div class="kpi-value" style="color: #38BDF8;">{total_scans}</div>
            </div>
            <div class="kpi-card">
                <div class="kpi-label">URLs Analyzed</div>
                <div class="kpi-value">{urls_analyzed}</div>
            </div>
            <div class="kpi-card">
                <div class="kpi-label">Messages &amp; Emails</div>
                <div class="kpi-value">{messages_analyzed} / {emails_analyzed}</div>
            </div>
            <div class="kpi-card">
                <div class="kpi-label">High Risk Incidents</div>
                <div class="kpi-value" style="color: #EF4444;">{high_risk_count}</div>
            </div>
        </div>

        <div class="glass-card">
            <div class="kpi-label">Threat Intelligence Summary</div>
            <div style="color: #E2E8F0; line-height: 1.6;">
                Recorded <strong>{total_scans}</strong> total scans with an average risk score of
                <strong>{avg_score}/100</strong>. Top observed category:
                <strong>{html.escape(str(top_cat))}</strong>. High-risk detections (&ge; 61):
                <strong>{high_risk_count}</strong>.
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    chart_col1, chart_col2 = st.columns(2, gap="large")
    with chart_col1:
        with st.container(border=True):
            render_section_heading("chart", "Top Scam Categories")
            if top_categories:
                cat_df = pd.DataFrame(top_categories).set_index("threat_category")["count"]
                st.bar_chart(cat_df, color="#A78BFA")
            else:
                st.bar_chart(df["threat_category"].value_counts(), color="#A78BFA")

    with chart_col2:
        with st.container(border=True):
            render_section_heading("shield", "Daily Scan Counts")
            if daily_counts:
                daily_df = pd.DataFrame(daily_counts).set_index("scan_date")["count"]
                st.bar_chart(daily_df, color="#38BDF8")
            else:
                st.bar_chart(df["verdict"].value_counts(), color="#38BDF8")

    with st.container(border=True):
        render_section_heading("chart", "Threat Trend Graph")
        trend_df = df[["score"]].reset_index(drop=True)
        trend_df.index = trend_df.index + 1
        st.line_chart(trend_df, color="#00D4FF")

    render_section_heading("warning", "High-Risk Incidents", "#EF4444")
    incidents = high_risk_incidents if high_risk_incidents is not None else [
        row for row in history if int(row.get("score", 0)) >= 61
    ]
    if incidents:
        st.dataframe(pd.DataFrame(incidents), width="stretch", hide_index=True)
    else:
        st.info("No high-risk incidents (score >= 61) recorded yet.")

    with st.expander("Full Scan History Log", expanded=False):
        st.dataframe(df, width="stretch", hide_index=True)


def render_security_awareness_center() -> None:
    """Render the redesigned Security Awareness Center with illustration and cards."""
    header_col, img_col = st.columns([1.4, 1], gap="large")
    with header_col:
        render_section_heading("shield", "Security Awareness Center")
        st.markdown(
            """
            <div class="workspace-banner">
                <p style="margin: 0; color: #CBD5E1; line-height: 1.55;">
                    Explore how phishing, typosquatting, OTP fraud, and financial scams
                    operate—and learn practical habits to stop social-engineering attacks
                    before you click.
                </p>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with img_col:
        aware_img = ASSETS_DIR / "security-awareness.webp"
        if aware_img.exists():
            st.image(str(aware_img), width="stretch")

    sections = [
        (
            "link",
            "1. Phishing",
            "Phishing attacks impersonate trusted brands, banks, or cloud providers via "
            "email, SMS, or messaging links to harvest login credentials and session access.",
            "Inspect the registered domain carefully rather than trusting display names.",
        ),
        (
            "search",
            "2. Typosquatting",
            "Typosquatting registers lookalike domains using slight spelling changes or "
            "homoglyphs (such as paypa1.com or g00gle-verify.xyz) to deceive quick glances.",
            "Bookmark critical portals instead of opening login links inside messages.",
        ),
        (
            "lock",
            "3. OTP Fraud",
            "Attackers pressure victims into sharing One-Time Passwords (OTPs), PINs, or CVVs "
            "by claiming an account will be blocked or a refund is waiting.",
            "Legitimate banks and support teams never ask for OTPs, PINs, or seed phrases.",
        ),
        (
            "warning",
            "4. Social Engineering",
            "Social engineering exploits fear, urgency, scarcity, and authority so victims "
            "react impulsively before verifying the request.",
            "Pause whenever a message demands action 'immediately' or 'within 24 hours'.",
        ),
        (
            "mail",
            "5. Financial Scams",
            "Financial fraud lures use fake invoices, overdue penalties, UPI payment requests, "
            "crypto airdrops, and unexpected lottery winnings to steal funds.",
            "Verify billing or payment alerts independently inside your official banking app.",
        ),
        (
            "shield",
            "6. Cybersecurity Best Practices",
            "Enable Multi-Factor Authentication (MFA), use a password manager that blocks "
            "autofill on spoofed domains, and verify unexpected alerts out-of-band.",
            "Treat unsolicited links and urgent credential prompts as untrusted by default.",
        ),
    ]

    col_left, col_right = st.columns(2)
    for idx, (icon_name, title, summary, tip) in enumerate(sections):
        target_col = col_left if idx % 2 == 0 else col_right
        with target_col:
            st.markdown(
                f"""
                <div class="glass-card" style="margin-bottom: 0.35rem;">
                    <div style="display:flex; align-items:center; gap:0.5rem; font-weight:700; color:#F8FAFC;">
                        {svg_icon(icon_name, 17, "#38BDF8")}
                        <span>{html.escape(title)}</span>
                    </div>
                </div>
                """,
                unsafe_allow_html=True,
            )
            with st.expander(f"Learn more: {title}", expanded=True):
                st.write(summary)
                st.info(f"Pro Tip: {tip}")


def _render_member_card(member: Dict[str, Any]) -> None:
    """Render a single cybersecurity-themed team member profile & contribution card."""
    name = html.escape(str(member.get("name", "")))
    initials = html.escape(str(member.get("initials", "BL")))
    focus = html.escape(str(member.get("focus", "Team Member")))
    items_html = "".join(
        f"<li>{html.escape(str(item))}</li>"
        for item in member.get("contributions", [])
    )
    st.markdown(
        f"""
        <div class="team-card">
            <div class="team-card-header">
                <div class="team-avatar">{initials}</div>
                <div>
                    <div class="team-name">{name}</div>
                    <div class="team-role-tag">{focus}</div>
                </div>
            </div>
            <ul class="team-contrib-list">
                {items_html}
            </ul>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_team_tab() -> None:
    """Render the Team tab with project info, member profile cards, contributions, and About Team."""
    render_section_heading("users", "Team & Contributors")
    st.markdown(
        f"""
        <div class="glass-card">
            <div class="kpi-label">Project &amp; Team Overview</div>
            <h3 style="margin: 0.15rem 0 0.25rem 0; color: #F8FAFC;">BaitLens</h3>
            <div style="color: #38BDF8; font-weight: 600; margin-bottom: 0.45rem;">
                See the bait before you click.
            </div>
            <div style="color: #CBD5E1; font-size: 0.94rem;">
                <strong>Team Name:</strong> {html.escape(TEAM_NAME)}
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    render_section_heading("shield", "Team Members & Contributions")

    row1_cols = st.columns(3)
    for col, member in zip(row1_cols, TEAM_MEMBERS[:3]):
        with col:
            _render_member_card(member)

    row2_cols = st.columns(2)
    for col, member in zip(row2_cols, TEAM_MEMBERS[3:]):
        with col:
            _render_member_card(member)

    render_section_heading("info", "About Team")
    st.markdown(
        """
        <div class="glass-card">
            <p style="margin: 0; color: #E2E8F0; line-height: 1.6;">
                The BaitLens Development Team collaboratively designed, developed, tested,
                documented, and presented this project as part of a cybersecurity awareness
                and threat-detection initiative.
            </p>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_footer() -> None:
    """Render the professional BaitLens footer with team attribution."""
    member_line = " | ".join(member["name"] for member in TEAM_MEMBERS)
    st.markdown(
        f"""
        <div class="baitlens-footer">
            <strong>Developed by: {html.escape(TEAM_NAME)}</strong><br>
            <span>Members: {html.escape(member_line)}</span><br><br>
            <strong>Built with Python, Streamlit and Explainable Security Analytics.</strong><br>
            BaitLens is an educational cybersecurity awareness platform and does not replace
            professional threat intelligence solutions.
        </div>
        """,
        unsafe_allow_html=True,
    )
