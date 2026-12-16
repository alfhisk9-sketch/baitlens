# 🛡️ BaitLens

**See the bait before you click.**

BaitLens is an **Explainable Phishing, Scam and Threat Analysis Platform** built with Python and Streamlit. It evaluates suspicious URLs and messages (SMS, email, WhatsApp, or social media) locally without databases, authentication, or paid APIs, producing a dynamic **Cyber Risk Meter**, **Threat Category**, **Confidence Score**, **Domain Intelligence**, **Threat Timeline**, **Analytics Dashboard**, and downloadable **TXT Threat Reports**.

---

## Features

- **Modern Dark Cybersecurity Dashboard**
  - Custom CSS glassmorphism UI, KPI summary cards, dynamic Risk Meter (`🟢 Safe`, `🟡 Low Risk`, `⚠️ Suspicious`, `🚨 High Risk`, `☠️ Likely Scam`), and visual Threat Timeline (*Why This Was Flagged*)
- **Advanced URL & Domain Intelligence**
  - Detects raw IP URLs, punycode (`xn--`), risky TLDs (`.xyz`, `.tk`, `.top`, `.zip`, etc.), URL shorteners, excessive subdomains, `@` tricks, long URLs, multi-hyphen abuse, suspicious keywords, and brand typosquatting
  - Inspects excessive query parameters, percent-encoded obfuscation, redirect parameters, suspicious file extensions (`.php`, `.exe`, `.zip`, `.scr`, etc.), and optional live HTTP redirect hops
  - Displays structured Domain Intelligence (registered domain, TLD, HTTPS status, subdomain count, IP/shortener/typosquatting status, domain age placeholder)
- **Social Engineering & Message Analysis**
  - Identifies **Threat Tactics Used**: `Urgency`, `Fear`, `Scarcity`, `Authority`, `Prize Bait`, `Financial Pressure`, and `Credential Harvesting`
  - Extracts embedded URLs automatically and flags brand-to-link mismatches
- **Threat Classification, Confidence & Reports**
  - Classifies scans into `Safe`, `Phishing`, `Credential Theft`, `OTP Scam`, `Lottery Scam`, `Banking Scam`, `Financial Fraud`, `Crypto Scam`, `Brand Impersonation`, or `Social Engineering`
  - Calculates assessment **Confidence %** and **Severity**
  - Exports formatted `.txt` Threat Analysis Reports via `st.download_button()`
- **Threat Intelligence Dashboard & Security Awareness Center**
  - Live session-state analytics (`st.metric()`, `st.bar_chart()`, `st.line_chart()`) tracking total scans, URLs vs. messages, average risk, high-risk detections, verdict distribution, and category frequency
  - Interactive 6-part Security Awareness Center covering Phishing, Typosquatting, OTP Fraud, Social Engineering, Scam Red Flags, and Best Practices

---

## Installation

```bash
git clone https://github.com/alfhisk9-sketch/baitlens.git
cd baitlens
python -m venv .venv
```

Activate the virtual environment:

- **Windows (PowerShell):**
  ```powershell
  .venv\Scripts\Activate.ps1
  ```
- **macOS / Linux:**
  ```bash
  source .venv/bin/activate
  ```

Install dependencies:

```bash
pip install -r requirements.txt
```

---

## Usage

Launch the Streamlit platform:

```bash
streamlit run app.py
```

Run the automated test suite:

```bash
pytest -v
```

---

## Screenshots

- **URL Analyzer:** Cyber Risk Meter, KPI cards, Domain Intelligence grid, Threat Timeline, Risk Reasons/Safe Signals expanders, and `.txt` Report Download.
- **Message Analyzer:** Threat Tactics badges, extracted URL inspection, combined scoring, and recommendations.
- **Threat Dashboard:** Session scan KPIs, Verdict & Category bar charts, and Risk Score trend line chart.
- **Security Awareness:** Interactive educational cards for phishing, typosquatting, OTP fraud, and defense best practices.

---

## Tech Stack

- **Python** — Core threat analysis, classification, and reporting engine
- **Streamlit** — Interactive cybersecurity dashboard and visualizations
- **tldextract** — Accurate offline domain, subdomain, and TLD parsing
- **validators** — URL syntax validation
- **requests** — Bounded read-only HTTP redirect inspection
- **pytest** — Automated test suite

---

## Folder Structure

```text
baitlens/
├── .streamlit/
│   └── config.toml
├── app.py
├── requirements.txt
├── README.md
├── config/
│   ├── __init__.py
│   └── rules.py
├── core/
│   ├── __init__.py
│   ├── input_parser.py
│   ├── url_analyzer.py
│   ├── message_analyzer.py
│   ├── scoring_engine.py
│   ├── advisor.py
│   └── report_generator.py
├── ui/
│   ├── __init__.py
│   ├── styles.py
│   └── components.py
└── tests/
    ├── __init__.py
    └── test_analyzers.py
```

---

## Hackathon Pitch

Phishing succeeds because most users see a malicious link *after* panic sets in—and traditional tools either sit behind paywalls or show an opaque "blocked" screen without explaining why. **BaitLens** puts an explainable threat analyst in every browser: zero setup, zero paid APIs, visual threat timelines, social-engineering tactic breakdowns, and downloadable incident reports that help anyone *"see the bait before you click."*
