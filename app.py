"""
app.py

Streamlit entry point for BaitLens ("See the bait before you click.") —
an explainable phishing, scam, and threat analysis SaaS platform.
"""

from datetime import datetime
from typing import Any, Dict, List

import streamlit as st

from config.rules import VERDICT_THRESHOLDS
from core.advisor import generate_recommendations
from core.input_parser import extract_urls
from core.message_analyzer import analyze_message
from core.report_generator import generate_text_report
from core.scoring_engine import calculate_final_score
from core.url_analyzer import analyze_url
from ui.components import (
    ASSETS_DIR,
    TEAM_MEMBERS,
    TEAM_NAME,
    render_cyber_risk_meter,
    render_domain_intelligence,
    render_footer,
    render_hero_section,
    render_section_heading,
    render_security_awareness_center,
    render_social_engineering_tactics,
    render_suspicious_keywords,
    render_team_tab,
    render_threat_dashboard,
    render_threat_timeline,
)
from ui.styles import apply_cyber_theme

_DEMO_SAFE_URL = "https://github.com"
_DEMO_RISKY_URL = "http://secure-bank-login-verify-account.xyz"
_DEMO_SCAM_MESSAGE = (
    "URGENT!\n\n"
    "Your account has been suspended.\n\n"
    "Verify your password immediately."
)

_NAV_PAGES = (
    ("URL Analyzer", "nav_url_btn"),
    ("Message Analyzer", "nav_msg_btn"),
    ("Threat Dashboard", "nav_dash_btn"),
    ("Security Awareness", "nav_aware_btn"),
    ("Team", "nav_team_btn"),
    ("How It Works", "nav_how_btn"),
)


def _init_session_state() -> None:
    """Initialize required Streamlit session state containers."""
    if "active_view" not in st.session_state:
        st.session_state["active_view"] = "URL Analyzer"
    if "scan_history" not in st.session_state:
        st.session_state["scan_history"] = []
    if "last_url_scan" not in st.session_state:
        st.session_state["last_url_scan"] = None
    if "last_message_scan" not in st.session_state:
        st.session_state["last_message_scan"] = None


def _set_active_view(page_name: str) -> None:
    """Switch the active SaaS workspace view."""
    st.session_state["active_view"] = page_name


def _record_scan(scan_type: str, raw_target: str, results: Dict[str, Any]) -> None:
    """Append a completed scan summary to session history for dashboard analytics."""
    preview = raw_target.strip().replace("\n", " ")
    if len(preview) > 48:
        preview = f"{preview[:45]}..."

    st.session_state["scan_history"].append(
        {
            "timestamp": datetime.now().strftime("%H:%M:%S"),
            "scan_type": scan_type,
            "target_preview": preview,
            "score": int(results.get("score", 0)),
            "confidence": int(results.get("confidence", 0)),
            "verdict": str(results.get("verdict", "Safe")),
            "threat_category": str(results.get("threat_category", "Safe")),
        }
    )


def _load_url_demo(sample_url: str) -> None:
    """Populate the URL input field with a demo URL and trigger analysis."""
    st.session_state["active_view"] = "URL Analyzer"
    st.session_state["url_analyzer_input"] = sample_url
    st.session_state["auto_run_url"] = True


def _load_message_demo(sample_message: str) -> None:
    """Populate the message text area with a demo scam message and trigger analysis."""
    st.session_state["active_view"] = "Message Analyzer"
    st.session_state["message_analyzer_input"] = sample_message
    st.session_state["auto_run_message"] = True


def _render_sidebar() -> None:
    """Render a clean, minimal cybersecurity sidebar."""
    with st.sidebar:
        logo_path = ASSETS_DIR / "baitlens-logo.png"
        if logo_path.exists():
            st.image(str(logo_path), width=92)

        st.markdown(
            """
            <div class="sidebar-brand-title">BaitLens</div>
            <div class="sidebar-brand-sub">Cybersecurity Threat Analysis Platform</div>
            """,
            unsafe_allow_html=True,
        )

        st.divider()
        st.subheader("Session Statistics")
        history = st.session_state.get("scan_history", [])
        high_risk = sum(1 for item in history if item.get("score", 0) >= 61)
        stat_c1, stat_c2 = st.columns(2)
        stat_c1.metric("Scans", len(history))
        stat_c2.metric("High Risk", high_risk)

        st.divider()
        st.subheader("Navigation Information")
        st.caption(f"Active Workspace: {st.session_state.get('active_view', 'URL Analyzer')}")
        for page_label, _ in _NAV_PAGES:
            st.write(f"• {page_label}")

        st.divider()
        st.subheader("Team Information")
        st.write(f"**{TEAM_NAME}**")
        for member in TEAM_MEMBERS:
            st.write(f"• {member['name']}")


def _render_navigation_bar() -> None:
    """Render the responsive horizontal workspace navigation bar."""
    active_view = st.session_state.get("active_view", "URL Analyzer")
    cols = st.columns(len(_NAV_PAGES))
    for col, (label, btn_key) in zip(cols, _NAV_PAGES):
        with col:
            st.button(
                label,
                key=btn_key,
                type="primary" if active_view == label else "secondary",
                on_click=_set_active_view,
                args=(label,),
                width="stretch",
            )
    st.divider()


def _render_analysis_details(
    results: Dict[str, Any],
    recommendations: List[str],
    raw_input: str,
    report_key: str,
    show_tactics: bool = False,
) -> None:
    """Render Circular Risk Meter, Domain Intelligence, Tactics, Keywords, Timeline, and Report."""
    render_cyber_risk_meter(results)

    if show_tactics:
        tactic_col, kw_col = st.columns(2)
        with tactic_col:
            render_social_engineering_tactics(results.get("tactics", []))
        with kw_col:
            render_suspicious_keywords(results.get("matched_keywords", []))

    domain_info = results.get("domain_intelligence") or {}
    if domain_info:
        render_domain_intelligence(domain_info)

    st.divider()

    col_timeline, col_right = st.columns([1.05, 1])
    with col_timeline:
        render_threat_timeline(
            results.get("breakdown", []),
            int(results.get("score", 0)),
        )

    with col_right:
        render_section_heading("info", "Risk Breakdown & Findings")
        breakdown = results.get("breakdown", [])
        if breakdown:
            for item in breakdown:
                st.write(f"- **+{item.get('points', 0)}** {item.get('signal', 'Signal')}")
        else:
            st.write("No risk points triggered.")

        risk_reasons = results.get("risk_reasons", [])
        with st.expander("Risk Reasons", expanded=bool(risk_reasons)):
            if risk_reasons:
                for reason in risk_reasons:
                    st.write(f"- {reason}")
            else:
                st.write("No risk reasons detected.")

        safe_signals = results.get("safe_signals", [])
        with st.expander("Safe Signals", expanded=not bool(risk_reasons)):
            if safe_signals:
                for signal in safe_signals:
                    st.write(f"- {signal}")
            else:
                st.write("No explicit safe signals recorded.")

    render_section_heading("shield", "Security Recommendations", "#10B981")
    for idx, advice in enumerate(recommendations, start=1):
        st.write(f"{idx}. {advice}")

    report_text = generate_text_report(results, raw_input, recommendations)
    st.download_button(
        label="Download Threat Analysis Report (.txt)",
        data=report_text,
        file_name=f"baitlens_{report_key}_report.txt",
        mime="text/plain",
        key=f"download_{report_key}_btn",
    )


def _render_url_analyzer_view() -> None:
    """Render the redesigned URL Analyzer workspace."""
    intro_col, img_col = st.columns([1.35, 1], gap="large")
    with intro_col:
        render_section_heading("link", "URL Threat Analyzer")
        st.markdown(
            """
            <div class="workspace-banner">
                <p style="margin: 0; color: #CBD5E1; line-height: 1.55;">
                    Inspect any web address for suspicious TLDs, typosquatting, punycode,
                    redirect parameters, URL shorteners, and domain intelligence signals.
                </p>
            </div>
            """,
            unsafe_allow_html=True,
        )
        demo_col1, demo_col2 = st.columns(2)
        with demo_col1:
            st.button(
                "Safe URL",
                on_click=_load_url_demo,
                args=(_DEMO_SAFE_URL,),
                key="demo_safe_url_btn",
                width="stretch",
            )
        with demo_col2:
            st.button(
                "Risky URL",
                on_click=_load_url_demo,
                args=(_DEMO_RISKY_URL,),
                key="demo_risky_url_btn",
                width="stretch",
            )
    with img_col:
        url_img = ASSETS_DIR / "url-analysis.webp"
        if url_img.exists():
            st.image(str(url_img), width="stretch")

    url_input = st.text_input(
        label="Target URL",
        placeholder="https://example.com",
        key="url_analyzer_input",
    )
    check_live = st.checkbox(
        "Check live HTTP redirects (bounded read-only HEAD request)",
        value=False,
        key="url_live_redirect_toggle",
    )

    analyze_clicked = st.button("Analyze URL", type="primary", key="analyze_url_btn")
    auto_run = st.session_state.pop("auto_run_url", False)

    if analyze_clicked or auto_run:
        cleaned_url = url_input.strip()
        if not cleaned_url:
            st.warning("Please enter a URL before clicking Analyze URL.")
            return

        url_results = analyze_url(cleaned_url, check_live=check_live)
        final_results = calculate_final_score(url_results=url_results)
        recommendations = generate_recommendations(final_results.get("risk_reasons", []))

        st.session_state["last_url_scan"] = {
            "raw_input": cleaned_url,
            "results": final_results,
            "recommendations": recommendations,
        }
        _record_scan("URL", cleaned_url, final_results)

    last_scan = st.session_state.get("last_url_scan")
    if last_scan:
        _render_analysis_details(
            last_scan["results"],
            last_scan["recommendations"],
            last_scan["raw_input"],
            report_key="url",
            show_tactics=False,
        )


def _render_message_analyzer_view() -> None:
    """Render the redesigned Message Analyzer workspace."""
    intro_col, img_col = st.columns([1.35, 1], gap="large")
    with intro_col:
        render_section_heading("mail", "Message & Phishing Analyzer")
        st.markdown(
            """
            <div class="workspace-banner">
                <p style="margin: 0; color: #CBD5E1; line-height: 1.55;">
                    Paste suspicious SMS, email, WhatsApp, or social-media messages to
                    uncover social-engineering tactics, credential lures, and hidden URLs.
                </p>
            </div>
            """,
            unsafe_allow_html=True,
        )
        st.button(
            "Sample Scam Message",
            on_click=_load_message_demo,
            args=(_DEMO_SCAM_MESSAGE,),
            key="demo_scam_msg_btn",
            width="stretch",
        )
    with img_col:
        phish_img = ASSETS_DIR / "phishing-detection.webp"
        if phish_img.exists():
            st.image(str(phish_img), width="stretch")

    message_input = st.text_area(
        label="Suspicious Message",
        placeholder="Paste the full SMS, email, WhatsApp, or chat message here...",
        height=175,
        key="message_analyzer_input",
    )

    analyze_clicked = st.button("Analyze Message", type="primary", key="analyze_message_btn")
    auto_run = st.session_state.pop("auto_run_message", False)

    if analyze_clicked or auto_run:
        cleaned_message = message_input.strip()
        if not cleaned_message:
            st.warning("Please enter a message before clicking Analyze Message.")
            return

        extracted_urls = extract_urls(cleaned_message)
        message_results = analyze_message(cleaned_message, urls=extracted_urls)

        highest_url_result = None
        if extracted_urls:
            url_assessments = [analyze_url(u) for u in extracted_urls]
            highest_url_result = max(
                url_assessments,
                key=lambda item: item.get("score", 0),
            )

        final_results = calculate_final_score(
            url_results=highest_url_result,
            message_results=message_results,
        )
        recommendations = generate_recommendations(final_results.get("risk_reasons", []))

        st.session_state["last_message_scan"] = {
            "raw_input": cleaned_message,
            "extracted_urls": extracted_urls,
            "results": final_results,
            "recommendations": recommendations,
        }
        _record_scan("Message", cleaned_message, final_results)

    last_scan = st.session_state.get("last_message_scan")
    if last_scan:
        extracted_urls = last_scan.get("extracted_urls", [])
        if extracted_urls:
            with st.expander(f"Extracted URLs ({len(extracted_urls)})", expanded=True):
                for found_url in extracted_urls:
                    st.code(found_url, language=None)

        _render_analysis_details(
            last_scan["results"],
            last_scan["recommendations"],
            last_scan["raw_input"],
            report_key="message",
            show_tactics=True,
        )


def _render_how_it_works_view() -> None:
    """Render the How It Works architectural overview workspace."""
    render_section_heading("info", "How BaitLens Works")
    st.write(
        "BaitLens combines lexical URL inspection, social-engineering heuristics, "
        "and transparent scoring—delivering instant triage without external paid APIs."
    )

    col1, col2, col3 = st.columns(3)
    with col1:
        st.markdown(
            """
            <div class="glass-card">
                <h4>1. URL &amp; Domain Intelligence</h4>
                <p>Parses domains with <code>tldextract</code> to catch raw IP hosts, punycode,
                risky TLDs, shorteners, excessive parameters, encoded paths, redirect params,
                suspicious extensions, and brand typosquatting.</p>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with col2:
        st.markdown(
            """
            <div class="glass-card">
                <h4>2. Social Engineering Detection</h4>
                <p>Analyzes message text for urgency, fear, scarcity, authority abuse,
                financial pressure, prize bait, credential/OTP harvesting, and brand-to-link
                mismatches.</p>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with col3:
        st.markdown(
            """
            <div class="glass-card">
                <h4>3. Explainable Scoring &amp; Reports</h4>
                <p>Blends URL risk (70%) and message risk (30%), computes threat category,
                confidence percentage, and severity, and exports downloadable TXT reports.</p>
            </div>
            """,
            unsafe_allow_html=True,
        )

    render_section_heading("chart", "Verdict Thresholds")
    for label, (low, high) in VERDICT_THRESHOLDS.items():
        st.write(f"- **{label}**: {low}–{high}")


def main() -> None:
    """Configure and launch the BaitLens Streamlit SaaS application."""
    logo_path = ASSETS_DIR / "baitlens-logo.png"
    page_icon = str(logo_path) if logo_path.exists() else "BaitLens"

    st.set_page_config(
        page_title="BaitLens | Threat Analysis Platform",
        page_icon=page_icon,
        layout="wide",
    )

    _init_session_state()
    apply_cyber_theme()
    _render_sidebar()

    render_hero_section(
        on_analyze_url=lambda: _set_active_view("URL Analyzer"),
        on_analyze_message=lambda: _set_active_view("Message Analyzer"),
    )
    _render_navigation_bar()

    active_view = st.session_state.get("active_view", "URL Analyzer")
    if active_view == "URL Analyzer":
        _render_url_analyzer_view()
    elif active_view == "Message Analyzer":
        _render_message_analyzer_view()
    elif active_view == "Threat Dashboard":
        render_threat_dashboard(st.session_state.get("scan_history", []))
        if st.session_state.get("scan_history"):
            if st.button("Clear Session Analytics", key="clear_history_btn"):
                st.session_state["scan_history"] = []
                st.rerun()
    elif active_view == "Security Awareness":
        render_security_awareness_center()
    elif active_view == "Team":
        render_team_tab()
    else:
        _render_how_it_works_view()

    render_footer()


if __name__ == "__main__":
    main()
