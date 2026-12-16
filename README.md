# 🛡️ BaitLens

**See the bait before you click.**

BaitLens is a lightweight, explainable cybersecurity triage application built with Python and Streamlit. Users can paste suspicious URLs or messages (SMS, email, WhatsApp, or social media) and immediately receive a transparent **0–100 Risk Score**, a clear **Verdict**, a **Risk Breakdown**, plain-English **Risk Reasons**, **Safe Signals**, and actionable **Security Recommendations**—without databases, user accounts, or paid third-party APIs.

---

## Features

- **URL Analyzer**
  - Detects raw IP address URLs, punycode (`xn--`) domains, and suspicious TLDs (`.tk`, `.top`, `.xyz`, `.click`, `.zip`, etc.)
  - Flags known URL shorteners, `@` symbol host tricks, excessive subdomains, long obfuscated URLs, and multi-hyphen domains
  - Detects suspicious phishing keywords (`login`, `verify`, `secure`, `wallet`, etc.) and brand typosquatting (`Google`, `Microsoft`, `Amazon`, `PayPal`, `GitHub`)
  - Highlights missing HTTPS while recognizing known safe domains
- **Message Analyzer**
  - Detects urgency tactics, account suspension threats, password/credential requests, and OTP/PIN/CVV harvesting
  - Identifies banking, lottery, prize, crypto, and generic-greeting scam patterns
  - Extracts embedded URLs automatically and flags brand-to-link mismatches
- **Explainable Scoring & Advisor**
  - Weighted scoring engine combining URL (70%) and message (30%) risk when both are present
  - Five clear verdicts: `Safe` (0–20), `Low Risk` (21–40), `Suspicious` (41–60), `High Risk` (61–80), `Likely Scam` (81–100)
  - Up to 5 tailored, deduplicated security recommendations
- **Interactive Demo Presets**
  - One-click **Safe URL**, **Risky URL**, and **Scam Message** buttons for instant demonstrations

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

Launch the Streamlit dashboard:

```bash
streamlit run app.py
```

Run the automated test suite:

```bash
pytest -v
```

---

## Screenshots

- **URL Analyzer Tab:** Displays risk score metric, progress bar, verdict banner, point breakdown, risk reasons, safe signals, and recommendations.
- **Message Analyzer Tab:** Extracts embedded URLs, highlights social-engineering triggers, and scores combined text + link risk.
- **How It Works Tab:** Summarizes the offline heuristic pipeline and verdict scale.

*(Add captured UI screenshots under a `docs/` folder after your local demo run.)*

---

## Tech Stack

- **Python** — Core analysis and scoring logic
- **Streamlit** — Interactive web dashboard
- **tldextract** — Accurate offline domain, subdomain, and TLD parsing
- **validators** — URL validation
- **requests** — HTTP utilities
- **pytest** — Unit and scenario testing

---

## Folder Structure

```text
baitlens/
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
│   └── advisor.py
└── tests/
    ├── __init__.py
    └── test_analyzers.py
```

---

## Future Improvements

- Optional safe read-only URL shortener expansion and TLS certificate inspection
- Support for `.eml` file upload to inspect email headers (`SPF`/`DKIM` mismatch indicators)
- Multilingual scam keyword packs and exportable JSON/PDF triage reports

---

## Hackathon Pitch

Phishing succeeds because most people only see a link *after* they panic or click—and existing security tools either hide behind paywalls or output an opaque "blocked" screen without teaching users *why*. **BaitLens** puts an explainable security analyst in anyone's browser in seconds: zero setup, zero API keys, and clear human-readable explanations that help everyday users *"see the bait before they click."*
