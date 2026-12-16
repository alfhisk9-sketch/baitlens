"""
ui/styles.py

Modern dark cybersecurity CSS styling and glassmorphism theme for BaitLens.
"""

import streamlit as st

_CUSTOM_CSS = """
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&family=JetBrains+Mono:wght@500;700&display=swap');

html, body, [class*="css"] {
    font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif;
}

.stApp {
    background: radial-gradient(circle at 12% 10%, rgba(0, 212, 255, 0.08), transparent 36%),
                radial-gradient(circle at 88% 15%, rgba(16, 185, 129, 0.06), transparent 34%),
                linear-gradient(180deg, #070B14 0%, #0B1220 100%);
    color: #E2E8F0;
}

section[data-testid="stSidebar"] {
    background: linear-gradient(180deg, #090E1A 0%, #0D1526 100%);
    border-right: 1px solid rgba(56, 189, 248, 0.16);
}

.hero-banner {
    background: rgba(15, 23, 42, 0.68);
    backdrop-filter: blur(14px);
    -webkit-backdrop-filter: blur(14px);
    border: 1px solid rgba(56, 189, 248, 0.22);
    border-radius: 16px;
    padding: 1.5rem 1.75rem;
    margin-bottom: 1.25rem;
    box-shadow: 0 10px 35px rgba(0, 0, 0, 0.35);
}

.hero-title {
    font-size: 2.15rem;
    font-weight: 800;
    letter-spacing: -0.02em;
    margin: 0;
    color: #F8FAFC;
}

.hero-tagline {
    font-size: 1.05rem;
    font-weight: 600;
    color: #38BDF8;
    margin: 0.25rem 0 0.55rem 0;
}

.hero-subtitle {
    font-size: 0.94rem;
    color: #94A3B8;
    margin: 0;
    line-height: 1.5;
}

.glass-card {
    background: rgba(15, 23, 42, 0.62);
    backdrop-filter: blur(12px);
    -webkit-backdrop-filter: blur(12px);
    border: 1px solid rgba(148, 163, 184, 0.18);
    border-radius: 14px;
    padding: 1.15rem 1.25rem;
    margin-bottom: 0.9rem;
    box-shadow: 0 8px 24px rgba(0, 0, 0, 0.25);
}

.kpi-grid {
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 0.85rem;
    margin-bottom: 1rem;
}

@media (max-width: 900px) {
    .kpi-grid {
        grid-template-columns: repeat(2, minmax(0, 1fr));
    }
}

.kpi-card {
    background: rgba(15, 23, 42, 0.72);
    backdrop-filter: blur(10px);
    border: 1px solid rgba(56, 189, 248, 0.18);
    border-radius: 12px;
    padding: 0.95rem 1.05rem;
}

.kpi-label {
    font-size: 0.74rem;
    text-transform: uppercase;
    letter-spacing: 0.08em;
    color: #94A3B8;
    margin-bottom: 0.35rem;
    font-weight: 600;
}

.kpi-value {
    font-size: 1.35rem;
    font-weight: 700;
    color: #F8FAFC;
    line-height: 1.2;
}

.risk-meter-card {
    background: rgba(15, 23, 42, 0.78);
    border-radius: 16px;
    padding: 1.35rem 1.5rem;
    margin: 0.75rem 0 1.15rem 0;
    box-shadow: 0 12px 32px rgba(0, 0, 0, 0.35);
}

.risk-meter-top {
    display: flex;
    justify-content: space-between;
    align-items: center;
    flex-wrap: wrap;
    gap: 0.75rem;
    margin-bottom: 0.85rem;
}

.risk-score-large {
    font-family: 'JetBrains Mono', monospace;
    font-size: 2.35rem;
    font-weight: 800;
    line-height: 1;
}

.risk-verdict-pill {
    display: inline-block;
    padding: 0.42rem 0.9rem;
    border-radius: 999px;
    font-size: 0.92rem;
    font-weight: 700;
    letter-spacing: 0.02em;
}

.meter-track {
    width: 100%;
    height: 14px;
    background: rgba(30, 41, 59, 0.95);
    border-radius: 999px;
    overflow: hidden;
    border: 1px solid rgba(148, 163, 184, 0.16);
}

.meter-fill {
    height: 100%;
    border-radius: 999px;
    transition: width 0.35s ease;
}

.timeline-step {
    display: flex;
    align-items: center;
    gap: 0.85rem;
    padding: 0.65rem 0.9rem;
    margin-bottom: 0.5rem;
    background: rgba(15, 23, 42, 0.65);
    border-left: 3px solid #38BDF8;
    border-radius: 8px;
}

.timeline-points {
    font-family: 'JetBrains Mono', monospace;
    font-weight: 700;
    color: #F87171;
    min-width: 54px;
}

.timeline-final {
    display: flex;
    justify-content: space-between;
    align-items: center;
    padding: 0.75rem 1rem;
    margin-top: 0.5rem;
    background: rgba(56, 189, 248, 0.12);
    border: 1px solid rgba(56, 189, 248, 0.32);
    border-radius: 10px;
    font-weight: 700;
}

.tactic-chip {
    display: inline-block;
    padding: 0.35rem 0.75rem;
    margin: 0.25rem 0.4rem 0.25rem 0;
    border-radius: 999px;
    background: rgba(245, 158, 11, 0.14);
    border: 1px solid rgba(245, 158, 11, 0.4);
    color: #FCD34D;
    font-size: 0.84rem;
    font-weight: 600;
}

.domain-grid {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 0.75rem;
}

@media (max-width: 900px) {
    .domain-grid {
        grid-template-columns: repeat(2, minmax(0, 1fr));
    }
}

.domain-item {
    background: rgba(15, 23, 42, 0.65);
    border: 1px solid rgba(148, 163, 184, 0.16);
    border-radius: 10px;
    padding: 0.75rem 0.9rem;
}

.domain-key {
    font-size: 0.74rem;
    color: #94A3B8;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    margin-bottom: 0.2rem;
}

.domain-val {
    font-family: 'JetBrains Mono', monospace;
    font-size: 0.9rem;
    color: #F1F5F9;
    word-break: break-word;
}

.team-card {
    background: rgba(15, 23, 42, 0.72);
    backdrop-filter: blur(12px);
    -webkit-backdrop-filter: blur(12px);
    border: 1px solid rgba(56, 189, 248, 0.22);
    border-radius: 14px;
    padding: 1.15rem 1.25rem;
    margin-bottom: 0.9rem;
    min-height: 225px;
    box-shadow: 0 8px 24px rgba(0, 0, 0, 0.28);
}

.team-card-header {
    display: flex;
    align-items: center;
    gap: 0.75rem;
    margin-bottom: 0.75rem;
}

.team-avatar {
    width: 42px;
    height: 42px;
    border-radius: 10px;
    background: rgba(56, 189, 248, 0.16);
    border: 1px solid rgba(56, 189, 248, 0.42);
    color: #38BDF8;
    display: flex;
    align-items: center;
    justify-content: center;
    font-family: 'JetBrains Mono', monospace;
    font-weight: 700;
    font-size: 0.95rem;
    flex-shrink: 0;
}

.team-name {
    font-size: 1.02rem;
    font-weight: 700;
    color: #F8FAFC;
    line-height: 1.25;
}

.team-role-tag {
    font-size: 0.76rem;
    color: #38BDF8;
    font-weight: 600;
    letter-spacing: 0.03em;
}

.team-contrib-list {
    margin: 0.4rem 0 0 0;
    padding-left: 1.15rem;
    color: #CBD5E1;
    font-size: 0.88rem;
    line-height: 1.55;
}

.baitlens-footer {
    margin-top: 2.5rem;
    padding: 1.25rem 1rem;
    border-top: 1px solid rgba(148, 163, 184, 0.16);
    text-align: center;
    color: #94A3B8;
    font-size: 0.86rem;
    line-height: 1.6;
}
</style>
"""


def apply_cyber_theme() -> None:
    """Inject custom dark cybersecurity CSS into the Streamlit application."""
    st.markdown(_CUSTOM_CSS, unsafe_allow_html=True)
