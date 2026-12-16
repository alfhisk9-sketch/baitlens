"""
ui/components.py

Reusable glassmorphism UI components, risk meter, timelines, charts,
and Security Awareness Center for BaitLens.
"""

import html
from typing import Any, Dict, List

import pandas as pd
import streamlit as st

_VERDICT_VISUALS: Dict[str, Dict[str, str]] = {
    "Safe": {
        "badge": "🛡️ Safe",
        "dot": "🟢",
        "color": "#10B981",
        "bg": "rgba(16, 185, 129, 0.16)",
        "border": "rgba(16, 185, 129, 0.45)",
    },
    "Low Risk": {
        "badge": "🟡 Low Risk",
        "dot": "🟡",
        "color": "#EAB308",
        "bg": "rgba(234, 179, 8, 0.16)",
        "border": "rgba(234, 179, 8, 0.45)",
    },
    "Suspicious": {
        "badge": "⚠️ Suspicious",
        "dot": "🟠",
        "color": "#F97316",
        "bg": "rgba(249, 115, 22, 0.16)",
        "border": "rgba(249, 115, 22, 0.45)",
    },
    "High Risk": {
        "badge": "🚨 High Risk",
        "dot": "🔴",
        "color": "#EF4444",
        "bg": "rgba(239, 68, 68, 0.16)",
        "border": "rgba(239, 68, 68, 0.45)",
    },
    "Likely Scam": {
        "badge": "☠️ Likely Scam",
        "dot": "☠️",
        "color": "#F43F5E",
        "bg": "rgba(244, 63, 94, 0.20)",
        "border": "rgba(244, 63, 94, 0.55)",
    },
}


def get_verdict_style(verdict: str) -> Dict[str, str]:
    """Return display metadata (colors, badge, dot) for a verdict label."""
    return _VERDICT_VISUALS.get(verdict, _VERDICT_VISUALS["Suspicious"])


def render_hero_header() -> None:
    """Render the glassmorphism BaitLens hero header."""
    st.markdown(
        """
        <div class="hero-banner">
            <div class="hero-title">🛡️ BaitLens</div>
            <div class="hero-tagline">See the bait before you click.</div>
            <p class="hero-subtitle">
                Explainable Phishing, Scam &amp; Threat Analysis Platform — inspect URLs,
                dissect social-engineering tactics, and visualize risk signals in real time.
            </p>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_cyber_risk_meter(results: Dict[str, Any]) -> None:
    """Render the Cyber Risk Meter and 4 KPI summary cards."""
    score = int(results.get("score", 0))
    verdict = str(results.get("verdict", "Safe"))
    confidence = int(results.get("confidence", 80))
    category = html.escape(str(results.get("threat_category", "Safe")))
    severity = html.escape(str(results.get("severity", "Low")))

    style = get_verdict_style(verdict)
    fill_width = max(4, min(score, 100)) if score > 0 else 2

    st.markdown(
        f"""
        <div class="risk-meter-card" style="border: 1px solid {style['border']};">
            <div class="risk-meter-top">
                <div>
                    <div class="kpi-label">Cyber Risk Meter</div>
                    <div class="risk-score-large" style="color: {style['color']};">
                        {style['dot']} {score}/100
                    </div>
                </div>
                <div class="risk-verdict-pill"
                     style="background: {style['bg']}; color: {style['color']}; border: 1px solid {style['border']};">
                    {html.escape(style['badge'])}
                </div>
            </div>
            <div class="meter-track">
                <div class="meter-fill"
                     style="width: {fill_width}%; background: {style['color']};"></div>
            </div>
        </div>

        <div class="kpi-grid">
            <div class="kpi-card">
                <div class="kpi-label">Risk Score</div>
                <div class="kpi-value" style="color: {style['color']};">{score} / 100</div>
            </div>
            <div class="kpi-card">
                <div class="kpi-label">Confidence</div>
                <div class="kpi-value" style="color: #38BDF8;">{confidence}%</div>
            </div>
            <div class="kpi-card">
                <div class="kpi-label">Threat Category</div>
                <div class="kpi-value">{category}</div>
            </div>
            <div class="kpi-card">
                <div class="kpi-label">Severity</div>
                <div class="kpi-value">{severity}</div>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_threat_timeline(breakdown: List[Dict[str, Any]], final_score: int) -> None:
    """Render the visual 'Why This Was Flagged' stacked analysis timeline."""
    st.subheader("Why This Was Flagged — Threat Timeline")
    if not breakdown:
        st.markdown(
            """
            <div class="glass-card">
                <strong>No Risk Triggers Fired</strong> — All evaluated indicators remained within safe baselines.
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

    st.subheader("Domain Intelligence")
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
    """Render detected social-engineering tactics as cyber badges."""
    st.subheader("Threat Tactics Used")
    if not tactics:
        st.info("No manipulative social-engineering tactics detected.")
        return

    chips = "".join(
        f'<span class="tactic-chip">✓ {html.escape(tactic)}</span>'
        for tactic in tactics
    )
    st.markdown(f'<div class="glass-card">{chips}</div>', unsafe_allow_html=True)


def render_threat_dashboard(history: List[Dict[str, Any]]) -> None:
    """Render the Threat Intelligence & Risk Visualization Dashboard tab."""
    st.subheader("Threat Intelligence Dashboard")
    st.write("Live session analytics across all URL and message scans performed in this session.")

    if not history:
        st.info(
            "No scans recorded yet. Run an analysis in the URL Analyzer or Message Analyzer "
            "tab to populate real-time threat metrics and charts."
        )
        return

    df = pd.DataFrame(history)
    total_scans = len(df)
    urls_analyzed = int((df["scan_type"] == "URL").sum())
    messages_analyzed = int((df["scan_type"] == "Message").sum())
    avg_risk = round(float(df["score"].mean()), 1)
    high_risk_count = int((df["score"] >= 61).sum())
    most_common_threat = str(df["threat_category"].mode().iloc[0])

    c1, c2, c3 = st.columns(3)
    c1.metric("Total Scans", total_scans)
    c2.metric("URLs Analyzed", urls_analyzed)
    c3.metric("Messages Analyzed", messages_analyzed)

    c4, c5, c6 = st.columns(3)
    c4.metric("Average Risk Score", f"{avg_risk} / 100")
    c5.metric("High-Risk Detections", high_risk_count)
    c6.metric("Most Common Threat", most_common_threat)

    st.divider()
    chart_col1, chart_col2 = st.columns(2)

    with chart_col1:
        st.subheader("Threat Distribution (By Verdict)")
        verdict_counts = df["verdict"].value_counts()
        st.bar_chart(verdict_counts)

    with chart_col2:
        st.subheader("Category Frequency")
        category_counts = df["threat_category"].value_counts()
        st.bar_chart(category_counts)

    st.subheader("Risk Score Trend Over Scans")
    trend_df = df[["score"]].reset_index(drop=True)
    trend_df.index = trend_df.index + 1
    st.line_chart(trend_df)

    with st.expander("Recent Scan Log", expanded=False):
        display_df = df[["timestamp", "scan_type", "target_preview", "score", "confidence", "verdict", "threat_category"]]
        st.dataframe(display_df, width="stretch", hide_index=True)


def render_security_awareness_center() -> None:
    """Render the Security Awareness Center educational tab."""
    st.subheader("Security Awareness Center")
    st.write("Learn how attackers craft digital bait and how to spot threats before clicking.")

    sections = [
        (
            "🎣 1. What is Phishing?",
            "Phishing is a deceptive attack where criminals impersonate trusted organizations "
            "(banks, cloud providers, delivery services) through emails, SMS, or chat links to "
            "steal passwords, payment cards, or session access.",
            "Always inspect the actual registered domain—not just the display name or subdomain.",
        ),
        (
            "🔤 2. What is Typosquatting?",
            "Typosquatting (URL hijacking) registers lookalike domains that mimic trusted brands "
            "using small spelling swaps or lookalike characters (e.g., paypa1.com or g00gle-verify.xyz).",
            "Bookmark critical banking and login portals instead of following links in messages.",
        ),
        (
            "🔐 3. What is OTP Fraud?",
            "Attackers trick victims into sharing One-Time Passwords (OTPs), PINs, or CVVs under "
            "the guise of 'verifying identity', 'blocking fraud', or 'claiming a refund'.",
            "No legitimate bank or support engineer will ever ask for your OTP, PIN, or seed phrase.",
        ),
        (
            "🧠 4. What is Social Engineering?",
            "Social engineering manipulates human emotions—fear, urgency, curiosity, greed, or "
            "respect for authority—so targets bypass logical checks and act impulsively.",
            "Pause whenever a message demands action 'immediately' or 'within 24 hours'.",
        ),
        (
            "🚩 5. Common Scam Red Flags",
            "Watch for unencrypted HTTP login pages, high-abuse TLDs (.xyz, .tk, .top), "
            "shortened URLs hiding destinations, generic greetings ('Dear Customer'), and "
            "mismatches between the brand named in text and the link domain.",
            "Check the BaitLens Domain Intelligence panel and Threat Timeline before trusting a link.",
        ),
        (
            "🛡️ 6. Best Cybersecurity Practices",
            "Enable phishing-resistant Multi-Factor Authentication (MFA), use a password manager "
            "(which refuses to autofill on lookalike domains), keep software updated, and verify "
            "unusual requests via an independent phone number or official app.",
            "Treat every unsolicited link or urgent payment request as untrusted until verified.",
        ),
    ]

    col_left, col_right = st.columns(2)
    for idx, (title, summary, tip) in enumerate(sections):
        target_col = col_left if idx % 2 == 0 else col_right
        with target_col:
            with st.expander(title, expanded=True):
                st.write(summary)
                st.info(f"Pro Tip: {tip}")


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
    st.markdown(
        f"""
        <div class="glass-card">
            <div class="kpi-label">Project &amp; Team Overview</div>
            <h3 style="margin: 0.15rem 0 0.25rem 0; color: #F8FAFC;">🛡️ BaitLens</h3>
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

    st.subheader("Team Members & Team Contributions")

    row1_cols = st.columns(3)
    for col, member in zip(row1_cols, TEAM_MEMBERS[:3]):
        with col:
            _render_member_card(member)

    row2_cols = st.columns(2)
    for col, member in zip(row2_cols, TEAM_MEMBERS[3:]):
        with col:
            _render_member_card(member)

    st.subheader("About Team")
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
