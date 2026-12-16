"""
app.py

Streamlit entry point for BaitLens ("See the bait before you click.").
"""

from typing import Any, Dict, List

import streamlit as st

from config.rules import VERDICT_THRESHOLDS
from core.advisor import generate_recommendations
from core.input_parser import extract_urls
from core.message_analyzer import analyze_message
from core.scoring_engine import calculate_final_score
from core.url_analyzer import analyze_url

_DEMO_SAFE_URL = "https://github.com"
_DEMO_RISKY_URL = "http://secure-bank-login-verify-account.xyz"
_DEMO_SCAM_MESSAGE = (
    "URGENT!\n\n"
    "Your account has been suspended.\n\n"
    "Verify your password immediately."
)


def _load_url_demo(sample_url: str) -> None:
    """Populate the URL input field with a demo URL and trigger analysis."""
    st.session_state["url_analyzer_input"] = sample_url
    st.session_state["auto_run_url"] = True


def _load_message_demo(sample_message: str) -> None:
    """Populate the message text area with a demo scam message and trigger analysis."""
    st.session_state["message_analyzer_input"] = sample_message
    st.session_state["auto_run_message"] = True


def _render_verdict_banner(verdict: str, score: int) -> None:
    """Display a color-coded Streamlit status alert matching the verdict."""
    message = f"Verdict: {verdict} (Risk Score: {score}/100)"
    if verdict == "Safe":
        st.success(message)
    elif verdict == "Low Risk":
        st.info(message)
    elif verdict == "Suspicious":
        st.warning(message)
    else:
        st.error(message)


def _render_analysis_results(
    results: Dict[str, Any],
    recommendations: List[str],
) -> None:
    """Render score metrics, progress bar, breakdown, signals, and advice."""
    score = int(results.get("score", 0))
    verdict = str(results.get("verdict", "Safe"))
    breakdown = results.get("breakdown", [])
    risk_reasons = results.get("risk_reasons", [])
    safe_signals = results.get("safe_signals", [])

    _render_verdict_banner(verdict, score)

    col_score, col_verdict, col_signals = st.columns(3)
    with col_score:
        st.metric(label="Risk Score", value=f"{score} / 100")
    with col_verdict:
        st.metric(label="Verdict", value=verdict)
    with col_signals:
        st.metric(label="Risk Indicators Found", value=len(breakdown))

    st.progress(min(max(score, 0), 100))

    st.subheader("Risk Breakdown")
    if breakdown:
        for item in breakdown:
            points = int(item.get("points", 0))
            signal = str(item.get("signal", "Unknown Signal"))
            st.write(f"+{points} {signal}")
    else:
        st.write("No risk points triggered.")

    with st.expander("Risk Reasons", expanded=bool(risk_reasons)):
        if risk_reasons:
            for reason in risk_reasons:
                st.write(f"- {reason}")
        else:
            st.write("No risk reasons detected.")

    with st.expander("Safe Signals", expanded=not bool(risk_reasons)):
        if safe_signals:
            for signal in safe_signals:
                st.write(f"- {signal}")
        else:
            st.write("No explicit safe signals recorded.")

    st.subheader("Security Recommendations")
    for idx, advice in enumerate(recommendations, start=1):
        st.write(f"{idx}. {advice}")


def _render_sidebar() -> None:
    """Render the BaitLens sidebar with project overview and tech stack."""
    with st.sidebar:
        st.title("BaitLens")
        st.caption("See the bait before you click.")

        st.subheader("About")
        st.write(
            "BaitLens is an explainable phishing and scam detection assistant "
            "that evaluates URLs and messages locally without databases, "
            "authentication, or paid APIs."
        )

        st.subheader("Tech Stack")
        for tech in ("Python", "Streamlit", "tldextract", "validators", "requests"):
            st.write(f"- {tech}")

        st.subheader("Verdict Scale")
        for label, (low, high) in VERDICT_THRESHOLDS.items():
            st.write(f"- {label}: {low}-{high}")


def _render_url_analyzer_tab() -> None:
    """Render Tab 1: URL Analyzer with demo buttons."""
    st.subheader("URL Analyzer")
    st.write("Paste a suspicious link below or load a demo preset to inspect it.")

    demo_col1, demo_col2, _ = st.columns([1, 1, 3])
    with demo_col1:
        st.button(
            "Safe URL",
            on_click=_load_url_demo,
            args=(_DEMO_SAFE_URL,),
            key="demo_safe_url_btn",
            use_container_width=True,
        )
    with demo_col2:
        st.button(
            "Risky URL",
            on_click=_load_url_demo,
            args=(_DEMO_RISKY_URL,),
            key="demo_risky_url_btn",
            use_container_width=True,
        )

    url_input = st.text_input(
        label="Enter URL",
        placeholder="https://example.com",
        key="url_analyzer_input",
    )

    analyze_clicked = st.button("Analyze URL", type="primary", key="analyze_url_btn")
    auto_run = st.session_state.pop("auto_run_url", False)

    if analyze_clicked or auto_run:
        cleaned_url = url_input.strip()
        if not cleaned_url:
            st.warning("Please enter a URL before clicking Analyze URL.")
            return

        url_results = analyze_url(cleaned_url)
        final_results = calculate_final_score(url_results=url_results)
        recommendations = generate_recommendations(
            final_results.get("risk_reasons", [])
        )
        _render_analysis_results(final_results, recommendations)


def _render_message_analyzer_tab() -> None:
    """Render Tab 2: Message Analyzer with demo button."""
    st.subheader("Message Analyzer")
    st.write(
        "Paste an email, SMS, WhatsApp, or social media message—or load the "
        "demo scam message—to inspect social-engineering and link risks."
    )

    demo_col1, _ = st.columns([1, 4])
    with demo_col1:
        st.button(
            "Scam Message",
            on_click=_load_message_demo,
            args=(_DEMO_SCAM_MESSAGE,),
            key="demo_scam_msg_btn",
            use_container_width=True,
        )

    message_input = st.text_area(
        label="Enter Message",
        placeholder="Paste the full SMS, email, WhatsApp, or chat message here...",
        height=180,
        key="message_analyzer_input",
    )

    analyze_clicked = st.button(
        "Analyze Message",
        type="primary",
        key="analyze_message_btn",
    )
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
        recommendations = generate_recommendations(
            final_results.get("risk_reasons", [])
        )

        if extracted_urls:
            with st.expander(
                f"Extracted URLs ({len(extracted_urls)})",
                expanded=True,
            ):
                for found_url in extracted_urls:
                    st.code(found_url, language=None)

        _render_analysis_results(final_results, recommendations)


def _render_how_it_works_tab() -> None:
    """Render Tab 3: How It Works."""
    st.subheader("How It Works")
    st.write(
        "BaitLens inspects URLs and messages using transparent, rule-based "
        "cybersecurity heuristics—no black-box AI or paid APIs required."
    )

    col1, col2, col3 = st.columns(3)
    with col1:
        st.write("1. URL Inspection")
        st.caption(
            "Splits domains with tldextract to catch raw IP hosts, punycode "
            "domains, risky TLDs, URL shorteners, excessive subdomains, and "
            "brand typosquatting."
        )
    with col2:
        st.write("2. Message Analysis")
        st.caption(
            "Scans message text for urgency tactics, account suspension threats, "
            "OTP or password harvesting, financial lures, and brand-link mismatches."
        )
    with col3:
        st.write("3. Explainable Scoring")
        st.caption(
            "Combines URL signals (70%) and message signals (30%) when both are "
            "present, clamps the score from 0 to 100, and pairs every flag with "
            "plain-English recommendations."
        )

    st.info(
        "Disclaimer: BaitLens is an educational and defensive triage assistant. "
        "A low score does not guarantee a link is completely safe—always verify "
        "unexpected requests through an official channel."
    )


def main() -> None:
    """Configure and launch the BaitLens Streamlit application."""
    st.set_page_config(
        page_title="BaitLens",
        page_icon="🛡️",
        layout="wide",
    )

    _render_sidebar()

    st.title("🛡️ BaitLens")
    st.subheader("See the bait before you click.")
    st.write(
        "BaitLens is an explainable phishing and scam detection assistant that "
        "evaluates URLs and messages and clearly explains risk indicators."
    )

    tab_url, tab_message, tab_info = st.tabs(
        ["URL Analyzer", "Message Analyzer", "How It Works"]
    )

    with tab_url:
        _render_url_analyzer_tab()

    with tab_message:
        _render_message_analyzer_tab()

    with tab_info:
        _render_how_it_works_tab()


if __name__ == "__main__":
    main()
