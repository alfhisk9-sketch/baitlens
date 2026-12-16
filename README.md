<div align="center">

# 🛡️ BaitLens
### *See the bait before you click.*

**An Explainable Phishing, Scam & Threat Analysis Platform built with Python & Streamlit**

*Zero Database · Zero Authentication · Zero Paid APIs · 100% Explainable Security Analytics*

</div>

---

## Overview

**BaitLens** evaluates suspicious URLs and messages (SMS, email, WhatsApp, and social media) locally and transforms opaque security checks into clear, human-readable intelligence. Every scan outputs a calibrated **0–100 Cyber Risk Meter**, **5-Tier Verdict**, **Threat Category**, **Confidence %**, **Domain Intelligence**, **Threat Timeline (*Why This Was Flagged*)**, actionable **Security Recommendations**, and a downloadable **`.txt` Threat Analysis Report**.

---

## Architecture Diagram

```mermaid
flowchart TD
    U["User (URL or Message Input)"] --> UI["Streamlit UI (app.py & ui/components.py)"]
    UI --> PARSER["Input Parser (core/input_parser.py)"]
    PARSER --> ENGINE["Analysis Engine Orchestration"]
    ENGINE --> URL["URL Analyzer (core/url_analyzer.py)"]
    ENGINE --> MSG["Message Analyzer (core/message_analyzer.py)"]
    URL --> SCORE["Scoring Engine (core/scoring_engine.py)"]
    MSG --> SCORE
    SCORE --> CLASS["Threat Classification & Confidence"]
    CLASS --> ADV["Advisor Engine & Report Generator"]
    ADV --> DASH["Results Dashboard, Risk Meter & Threat Timeline"]
```

Full architectural documentation is available in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

---

## Features

- **Dark Cybersecurity Dashboard:** Custom glassmorphism CSS theme, KPI summary cards, and dynamic Cyber Risk Meter (`🟢 Safe`, `🟡 Low Risk`, `⚠️ Suspicious`, `🚨 High Risk`, `☠️ Likely Scam`).
- **URL & Domain Intelligence Engine:**
  - Offline Public Suffix List parsing via `tldextract`
  - Detects raw IP URLs, punycode (`xn--`), suspicious TLDs (`.xyz`, `.tk`, `.top`, `.zip`, etc.), URL shorteners, excessive subdomains, `@` host tricks, long URLs, and multi-hyphen abuse
  - Detects suspicious keyword stacking, query parameter bloat, percent-encoded obfuscation, redirect query parameters, risky file extensions (`.exe`, `.php`, `.zip`, `.scr`), and homoglyph/fuzzy brand typosquatting
  - Optional SSRF-guarded live HTTP `HEAD` redirect check
- **Message & Social Engineering Engine:**
  - Whole-word regex boundary checks for urgency, account threats, scarcity, authority abuse, financial pressure, OTP/PIN/CVV requests, banking/UPI lures, lottery/prize baits, crypto scams, and generic greetings
  - Extracts embedded URLs automatically and flags **Brand-to-Link Mismatches**
  - Displays detected **Threat Tactics Used** (`Urgency`, `Fear`, `Scarcity`, `Authority`, `Prize Bait`, `Financial Pressure`, `Credential Harvesting`)
- **Explainable Timeline & Reports:**
  - Step-by-step **Why This Was Flagged** point flow
  - Up to 5 deduplicated, context-aware recommendations
  - One-click **`.txt` Threat Analysis Report** download via `st.download_button()`
- **Threat Intelligence Dashboard & Security Awareness Center:**
  - Live session metrics (`st.metric`), Verdict & Category distributions (`st.bar_chart`), Risk Score trend (`st.line_chart`), and scan history table
  - Interactive 6-module **Security Awareness Center** covering Phishing, Typosquatting, OTP Fraud, Social Engineering, Scam Red Flags, and Best Practices

---

## How It Works

1. **Parse Input (`core/input_parser.py`):** Normalizes text, validates URLs with `validators`, converts bare `www.` links to `https://`, and extracts unique URLs from messages.
2. **Analyze Indicators (`core/url_analyzer.py`, `core/message_analyzer.py`):** Evaluates technical domain heuristics and behavioral social-engineering cues against centralized rules in `config/rules.py`.
3. **Score & Classify (`core/scoring_engine.py`):**
   - URL-only or message-only inputs use their respective clamped `0–100` score.
   - Messages containing URLs blend the highest-risk extracted URL (`70%`) with message risk (`30%`).
   - Computes **Confidence %** (scaling when multiple independent indicators corroborate) and **Severity**.
4. **Advise & Report (`core/advisor.py`, `core/report_generator.py`):** Produces tailored defensive recommendations and exportable plain-text incident reports.

---

## Threat Classification

BaitLens classifies every scan into one of **10 Threat Categories** and maps scores to **5 Verdict Levels**:

| Threat Categories | Verdict Scale |
| :--- | :--- |
| `Safe` · `Phishing` · `Credential Theft` · `OTP Scam` · `Lottery Scam` · `Banking Scam` · `Financial Fraud` · `Crypto Scam` · `Brand Impersonation` · `Social Engineering` | `0–20` **Safe** · `21–40` **Low Risk** · `41–60` **Suspicious** · `61–80` **High Risk** · `81–100` **Likely Scam** |

---

## Demo Examples

BaitLens includes built-in one-click demo buttons inside the UI:

| Demo Preset | Sample Input | Expected Verdict | Key Triggered Signals |
| :--- | :--- | :--- | :--- |
| **🛡️ Safe URL** | `https://github.com` | **Safe** (`0/100`) | Uses HTTPS encryption; matches `KNOWN_SAFE_DOMAINS` |
| **🚨 Risky URL** | `http://secure-bank-login-verify-account.xyz` | **High Risk** (`65/100`) | Missing HTTPS (`+15`), Suspicious TLD `.xyz` (`+15`), 4 Hyphens (`+10`), 4 Phishing Keywords (`+25`) |
| **☠️ Scam Message** | `URGENT! Your account has been suspended. Verify your password immediately.` | **Likely Scam** (`85/100`) | Urgency (`+15`), Account Threat (`+20`), Credential Request (`+25`), Phishing Triad (`+25`) |

---

## Screenshots Section

- **🔍 URL Analyzer:** Dark glassmorphism header, Cyber Risk Meter, KPI cards, 14-field Domain Intelligence grid, Threat Timeline, Risk Reasons/Safe Signals expanders, and `.txt` report download.
- **💬 Message Analyzer:** Threat Tactics badges, extracted URL inspection, combined 70/30 scoring, and tailored defense advice.
- **📊 Threat Dashboard:** Live session KPIs, Verdict Distribution bar chart, Category Frequency bar chart, and Risk Score Trend line chart.
- **🎓 Security Awareness:** 6 interactive cards explaining Phishing, Typosquatting, OTP Fraud, Social Engineering, Red Flags, and Best Practices.

---

## Installation & Usage

```bash
git clone https://github.com/alfhisk9-sketch/baitlens.git
cd baitlens
python -m venv .venv
```

Activate the virtual environment:

- **Windows (PowerShell):** `.venv\Scripts\Activate.ps1`
- **macOS / Linux:** `source .venv/bin/activate`

Install dependencies, run tests, and launch the dashboard:

```bash
pip install -r requirements.txt
pytest -v
streamlit run app.py
```

---

## Documentation & Presentation Pack

- [Project Report (18-Section Academic & Technical Report)](docs/PROJECT_REPORT.md)
- [System Architecture & Mermaid Diagrams](docs/ARCHITECTURE.md)
- [Deployment Guide (Streamlit Community Cloud / Railway / Render)](DEPLOYMENT.md)
- [12-Slide Presentation Content & Speaker Notes](docs/PRESENTATION_CONTENT.md)
- [3-Minute Live Demo Script](docs/DEMO_SCRIPT.md)
- [30 Viva Questions & Answers](docs/VIVA_QUESTIONS.md)
- [Judge & Elevator Pitches (30s / 1m / 3m)](docs/JUDGE_PITCH.md)
- [Resume, LinkedIn, GitHub & Portfolio Descriptions](docs/RESUME_AND_PORTFOLIO.md)
- [Future Scope & Roadmap](docs/FUTURE_SCOPE.md)

---

## Team Members

**Team Name:** BaitLens Development Team

1. **Shaik Samadani Basheer Alfhi**
2. **Rabbani**
3. **Krishna**
4. **Tarun Sai**
5. **Akhil**

## Team Contribution

| Team Member | Key Responsibilities |
| :--- | :--- |
| **Shaik Samadani Basheer Alfhi** | Project Architecture, Threat Detection Logic, Streamlit Development, GitHub Repository Management, Testing & Integration |
| **Rabbani** | Research & Requirement Analysis, Scam and Phishing Data Collection, Testing Support |
| **Krishna** | Documentation, Presentation Preparation, UI Feedback |
| **Tarun Sai** | Feature Validation, Sample Dataset Collection, Functional Testing |
| **Akhil** | Security Awareness Content, Report Review, Demo Preparation Support |

> *"All team members contributed to the successful design, development, testing, documentation, and presentation of BaitLens."*

---

## Future Scope

- Live WHOIS / RDAP domain-age queries and TLS certificate inspection
- `.eml` email header forensics (`SPF`, `DKIM`, `DMARC` alignment)
- QR code ("Quishing") image decoding and multilingual scam dictionaries
- Lightweight local NLP classifier alongside deterministic rules and a FastAPI browser-extension backend

See [docs/FUTURE_SCOPE.md](docs/FUTURE_SCOPE.md) for the complete roadmap.
