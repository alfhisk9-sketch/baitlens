"""
ui/styles.py

Premium dark cybersecurity SaaS CSS theme, circular risk meter,
glassmorphism cards, and responsive layout rules for BaitLens.
"""

import streamlit as st

_CUSTOM_CSS = """
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&family=JetBrains+Mono:wght@500;700&display=swap');

@keyframes baitlensFadeIn {
    from {
        opacity: 0;
        transform: translateY(8px);
    }
    to {
        opacity: 1;
        transform: translateY(0);
    }
}

html, body, [class*="css"] {
    font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif;
}

.stApp {
    background:
        radial-gradient(circle at 10% 8%, rgba(0, 212, 255, 0.10), transparent 36%),
        radial-gradient(circle at 88% 12%, rgba(139, 92, 246, 0.09), transparent 34%),
        linear-gradient(180deg, #050811 0%, #09101E 55%, #060B15 100%);
    color: #E2E8F0;
    overflow-x: hidden;
}

.block-container {
    padding-top: 1.75rem;
    padding-bottom: 2.5rem;
    max-width: 1260px;
    animation: baitlensFadeIn 0.45s ease-out both;
}

hr {
    margin: 1.5rem 0;
    border-color: rgba(148, 163, 184, 0.18);
}

button:focus-visible,
input:focus-visible,
textarea:focus-visible,
[tabindex]:focus-visible {
    outline: 2px solid #38BDF8 !important;
    outline-offset: 2px !important;
}

section[data-testid="stSidebar"] {
    background: linear-gradient(180deg, #070C17 0%, #0B1324 100%);
    border-right: 1px solid rgba(56, 189, 248, 0.16);
}

.stImage img {
    border-radius: 14px;
    border: 1px solid rgba(56, 189, 248, 0.22);
    box-shadow: 0 12px 30px rgba(0, 0, 0, 0.35);
    max-width: 100%;
    height: auto;
}

/* Hero Section */
.hero-left-card {
    background: rgba(15, 23, 42, 0.70);
    backdrop-filter: blur(16px);
    -webkit-backdrop-filter: blur(16px);
    border: 1px solid rgba(56, 189, 248, 0.28);
    border-radius: 18px;
    padding: 1.85rem 1.95rem;
    margin-bottom: 0.9rem;
    box-shadow: 0 16px 42px rgba(0, 0, 0, 0.42), 0 0 28px rgba(56, 189, 248, 0.14);
    transition: transform 0.26s cubic-bezier(0.22, 1, 0.36, 1), border-color 0.26s ease, box-shadow 0.26s ease;
}

.hero-left-card:hover {
    transform: translateY(-3px);
    border-color: rgba(56, 189, 248, 0.56);
    box-shadow: 0 20px 48px rgba(0, 0, 0, 0.48), 0 0 38px rgba(56, 189, 248, 0.24);
}

.hero-eyebrow {
    display: inline-flex;
    align-items: center;
    gap: 0.45rem;
    font-size: 0.76rem;
    font-weight: 700;
    letter-spacing: 0.1em;
    text-transform: uppercase;
    color: #38BDF8;
    background: rgba(56, 189, 248, 0.12);
    border: 1px solid rgba(56, 189, 248, 0.3);
    padding: 0.3rem 0.72rem;
    border-radius: 999px;
    margin-bottom: 0.8rem;
}

.hero-brand {
    font-size: 2.55rem;
    font-weight: 800;
    letter-spacing: 0.04em;
    line-height: 1.05;
    margin: 0;
    background: linear-gradient(90deg, #F8FAFC 0%, #38BDF8 55%, #A78BFA 100%);
    -webkit-background-clip: text;
    -webkit-text-fill-color: transparent;
}

.hero-tagline {
    font-size: 1.12rem;
    font-weight: 600;
    color: #38BDF8;
    margin: 0.4rem 0 0.25rem 0;
}

.hero-subheadline {
    font-size: 0.98rem;
    font-weight: 600;
    color: #E2E8F0;
    margin: 0 0 0.65rem 0;
}

.hero-desc {
    font-size: 0.94rem;
    color: #B8C7DC;
    line-height: 1.6;
    margin: 0;
}

/* Glassmorphism & Interactive Cards */
.glass-card {
    background: rgba(15, 23, 42, 0.68);
    backdrop-filter: blur(12px);
    -webkit-backdrop-filter: blur(12px);
    border: 1px solid rgba(148, 163, 184, 0.20);
    border-radius: 14px;
    padding: 1.2rem 1.3rem;
    margin-bottom: 1rem;
    box-shadow: 0 8px 26px rgba(0, 0, 0, 0.30);
    transition: transform 0.24s cubic-bezier(0.22, 1, 0.36, 1), border-color 0.24s ease, box-shadow 0.24s ease;
}

.glass-card:hover {
    transform: translateY(-2px);
    border-color: rgba(56, 189, 248, 0.42);
    box-shadow: 0 12px 30px rgba(0, 0, 0, 0.38), 0 0 20px rgba(56, 189, 248, 0.12);
}

.section-heading {
    display: flex;
    align-items: center;
    gap: 0.55rem;
    font-size: 1.22rem;
    font-weight: 700;
    color: #F8FAFC;
    margin: 1.35rem 0 0.85rem 0;
}

.workspace-banner {
    background: rgba(15, 23, 42, 0.66);
    border: 1px solid rgba(56, 189, 248, 0.22);
    border-radius: 14px;
    padding: 1.15rem 1.3rem;
    margin-bottom: 1.15rem;
    transition: border-color 0.24s ease, box-shadow 0.24s ease;
}

.workspace-banner:hover {
    border-color: rgba(56, 189, 248, 0.42);
    box-shadow: 0 0 22px rgba(56, 189, 248, 0.10);
}

/* KPI Grid */
.kpi-grid {
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 0.95rem;
    margin-bottom: 1.35rem;
}

.kpi-card {
    background: rgba(15, 23, 42, 0.76);
    backdrop-filter: blur(10px);
    border: 1px solid rgba(56, 189, 248, 0.22);
    border-radius: 12px;
    padding: 1rem 1.1rem;
    box-shadow: 0 8px 22px rgba(0, 0, 0, 0.28), 0 0 16px rgba(56, 189, 248, 0.08);
    transition: transform 0.22s cubic-bezier(0.22, 1, 0.36, 1), border-color 0.22s ease, box-shadow 0.22s ease;
}

.kpi-card:hover {
    transform: translateY(-3px);
    border-color: rgba(56, 189, 248, 0.50);
    box-shadow: 0 12px 28px rgba(0, 0, 0, 0.38), 0 0 24px rgba(56, 189, 248, 0.20);
}

.kpi-label {
    font-size: 0.74rem;
    text-transform: uppercase;
    letter-spacing: 0.08em;
    color: #B8C7DC;
    margin-bottom: 0.35rem;
    font-weight: 600;
}

.kpi-value {
    font-size: 1.32rem;
    font-weight: 700;
    color: #F8FAFC;
    line-height: 1.2;
    word-break: break-word;
}

/* Circular Cyber Risk Meter */
.risk-meter-card {
    background: rgba(15, 23, 42, 0.82);
    backdrop-filter: blur(14px);
    border-radius: 16px;
    padding: 1.45rem 1.6rem;
    margin: 1rem 0 1.35rem 0;
    box-shadow: 0 14px 38px rgba(0, 0, 0, 0.42), 0 0 28px rgba(56, 189, 248, 0.12);
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 1.5rem;
    transition: transform 0.24s cubic-bezier(0.22, 1, 0.36, 1), box-shadow 0.24s ease;
}

.risk-meter-card:hover {
    transform: translateY(-2px);
    box-shadow: 0 18px 44px rgba(0, 0, 0, 0.48), 0 0 36px rgba(56, 189, 248, 0.20);
}

.circular-gauge {
    width: 156px;
    height: 156px;
    border-radius: 50%;
    display: flex;
    align-items: center;
    justify-content: center;
    flex-shrink: 0;
    box-shadow: 0 0 28px rgba(0, 0, 0, 0.45);
}

.circular-gauge-core {
    width: 122px;
    height: 122px;
    border-radius: 50%;
    background: #080E1B;
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    text-align: center;
    border: 1px solid rgba(148, 163, 184, 0.18);
}

.gauge-score-num {
    font-family: 'JetBrains Mono', monospace;
    font-size: 1.85rem;
    font-weight: 800;
    line-height: 1.05;
}

.gauge-score-sub {
    font-size: 0.74rem;
    color: #B8C7DC;
    text-transform: uppercase;
    letter-spacing: 0.08em;
    margin-top: 0.2rem;
}

.risk-meter-meta {
    flex: 1;
    min-width: 220px;
}

.risk-verdict-pill {
    display: inline-flex;
    align-items: center;
    gap: 0.45rem;
    padding: 0.45rem 0.95rem;
    border-radius: 999px;
    font-size: 0.94rem;
    font-weight: 700;
    letter-spacing: 0.02em;
    margin-bottom: 0.75rem;
}

.meter-track {
    width: 100%;
    height: 10px;
    background: rgba(30, 41, 59, 0.95);
    border-radius: 999px;
    overflow: hidden;
    border: 1px solid rgba(148, 163, 184, 0.16);
    margin-top: 0.45rem;
}

.meter-fill {
    height: 100%;
    border-radius: 999px;
}

/* Timeline, Tactics, Keywords, Domain Grid */
.timeline-step {
    display: flex;
    align-items: center;
    gap: 0.85rem;
    padding: 0.7rem 0.95rem;
    margin-bottom: 0.55rem;
    background: rgba(15, 23, 42, 0.70);
    border-left: 3px solid #38BDF8;
    border-radius: 8px;
    transition: transform 0.2s ease, background 0.2s ease;
}

.timeline-step:hover {
    transform: translateX(3px);
    background: rgba(30, 41, 59, 0.78);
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
    border: 1px solid rgba(56, 189, 248, 0.34);
    border-radius: 10px;
    font-weight: 700;
}

.tactic-chip {
    display: inline-block;
    padding: 0.35rem 0.78rem;
    margin: 0.25rem 0.4rem 0.25rem 0;
    border-radius: 999px;
    background: rgba(245, 158, 11, 0.14);
    border: 1px solid rgba(245, 158, 11, 0.42);
    color: #FCD34D;
    font-size: 0.84rem;
    font-weight: 600;
}

.keyword-chip {
    display: inline-block;
    padding: 0.3rem 0.7rem;
    margin: 0.22rem 0.35rem 0.22rem 0;
    border-radius: 8px;
    background: rgba(239, 68, 68, 0.14);
    border: 1px solid rgba(239, 68, 68, 0.42);
    color: #FCA5A5;
    font-family: 'JetBrains Mono', monospace;
    font-size: 0.82rem;
    font-weight: 600;
}

.domain-grid {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 0.75rem;
}

.domain-item {
    background: rgba(15, 23, 42, 0.70);
    border: 1px solid rgba(148, 163, 184, 0.18);
    border-radius: 10px;
    padding: 0.8rem 0.95rem;
    transition: transform 0.2s ease, border-color 0.2s ease;
}

.domain-item:hover {
    transform: translateY(-2px);
    border-color: rgba(56, 189, 248, 0.38);
}

.domain-key {
    font-size: 0.74rem;
    color: #B8C7DC;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    margin-bottom: 0.2rem;
}

.domain-val {
    font-family: 'JetBrains Mono', monospace;
    font-size: 0.90rem;
    color: #F8FAFC;
    word-break: break-word;
}

/* Chart Card Containers */
[data-testid="stVerticalBlockBorderWrapper"] {
    background: rgba(15, 23, 42, 0.68);
    backdrop-filter: blur(12px);
    -webkit-backdrop-filter: blur(12px);
    border: 1px solid rgba(56, 189, 248, 0.22) !important;
    border-radius: 14px !important;
    padding: 1rem 1.15rem !important;
    margin-bottom: 1.1rem;
    box-shadow: 0 10px 28px rgba(0, 0, 0, 0.32), 0 0 18px rgba(56, 189, 248, 0.08);
    transition: transform 0.22s ease, border-color 0.22s ease, box-shadow 0.22s ease;
}

[data-testid="stVerticalBlockBorderWrapper"]:hover {
    transform: translateY(-2px);
    border-color: rgba(56, 189, 248, 0.44) !important;
    box-shadow: 0 14px 34px rgba(0, 0, 0, 0.40), 0 0 24px rgba(56, 189, 248, 0.16);
}

/* Team Cards (Equal Height) */
.team-card {
    background: rgba(15, 23, 42, 0.74);
    backdrop-filter: blur(12px);
    -webkit-backdrop-filter: blur(12px);
    border: 1px solid rgba(56, 189, 248, 0.24);
    border-radius: 14px;
    padding: 1.2rem 1.3rem;
    margin-bottom: 1rem;
    min-height: 276px;
    height: 100%;
    display: flex;
    flex-direction: column;
    justify-content: flex-start;
    box-shadow: 0 8px 24px rgba(0, 0, 0, 0.30), 0 0 16px rgba(56, 189, 248, 0.08);
    transition: transform 0.24s cubic-bezier(0.22, 1, 0.36, 1), border-color 0.24s ease, box-shadow 0.24s ease;
}

.team-card:hover {
    transform: translateY(-3px);
    border-color: rgba(56, 189, 248, 0.50);
    box-shadow: 0 14px 32px rgba(0, 0, 0, 0.38), 0 0 24px rgba(56, 189, 248, 0.18);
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

.sidebar-brand-title {
    font-size: 1.28rem;
    font-weight: 800;
    color: #F8FAFC;
    margin: 0.35rem 0 0.1rem 0;
}

.sidebar-brand-sub {
    font-size: 0.8rem;
    color: #38BDF8;
    font-weight: 600;
    margin-bottom: 0.75rem;
}

.baitlens-footer {
    margin-top: 2.75rem;
    padding: 1.4rem 1rem;
    border-top: 1px solid rgba(148, 163, 184, 0.20);
    text-align: center;
    color: #B8C7DC;
    font-size: 0.87rem;
    line-height: 1.7;
}

/* Responsive Breakpoints (Laptop, Tablet, Mobile) */
@media (max-width: 1100px) {
    .hero-brand {
        font-size: 2.15rem;
    }
    .kpi-grid {
        grid-template-columns: repeat(2, minmax(0, 1fr));
    }
}

@media (max-width: 820px) {
    .domain-grid {
        grid-template-columns: repeat(2, minmax(0, 1fr));
    }
    .risk-meter-card {
        flex-direction: column;
        align-items: flex-start;
    }
    .team-card {
        min-height: 245px;
    }
}

@media (max-width: 560px) {
    .block-container {
        padding: 1rem 0.75rem 1.75rem 0.75rem;
    }
    .hero-brand {
        font-size: 1.75rem;
    }
    .hero-left-card {
        padding: 1.2rem 1.1rem;
    }
    .circular-gauge {
        width: 128px;
        height: 128px;
    }
    .circular-gauge-core {
        width: 98px;
        height: 98px;
    }
    .gauge-score-num {
        font-size: 1.5rem;
    }
    .kpi-grid,
    .domain-grid {
        grid-template-columns: 1fr;
    }
    .team-card {
        min-height: auto;
    }
}

@media (prefers-reduced-motion: reduce) {
    .block-container,
    .hero-left-card,
    .glass-card,
    .kpi-card,
    .risk-meter-card,
    .timeline-step,
    .domain-item,
    .team-card,
    [data-testid="stVerticalBlockBorderWrapper"] {
        animation: none !important;
        transition: none !important;
    }
}
</style>
"""


def apply_cyber_theme() -> None:
    """Inject custom dark cybersecurity SaaS CSS into the Streamlit application."""
    st.markdown(_CUSTOM_CSS, unsafe_allow_html=True)
