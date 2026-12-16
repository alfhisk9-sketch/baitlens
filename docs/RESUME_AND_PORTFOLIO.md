# BaitLens — Resume, LinkedIn, GitHub & Portfolio Descriptions

**Team Name:** BaitLens Development Team  
**Team Members:** Shaik Samadani Basheer Alfhi, Rabbani, Krishna, Tarun Sai, Akhil

---

## 1. Resume Version (3 Lines)

- Co-developed **BaitLens** with the **BaitLens Development Team**, an explainable phishing, scam, and social-engineering threat analysis platform in **Python** and **Streamlit** using `tldextract`, `validators`, and `requests` with zero paid APIs.
- Collaborated on modular URL & message inspection pipelines detecting typosquatting, punycode, risky TLDs, redirect chains, brand-link mismatches, and 7 social-engineering tactics across a weighted `0–100` scoring engine.
- Contributed to a dark glassmorphism dashboard featuring a Cyber Risk Meter, Domain Intelligence grid, Threat Timeline, live session analytics charts, `.txt` incident report exports, and automated `pytest` + Streamlit `AppTest` verification.

---

## 2. LinkedIn Project Description

**BaitLens — Explainable Phishing, Scam & Threat Analysis Platform**  
*"See the bait before you click."*

As part of the **BaitLens Development Team** (Shaik Samadani Basheer Alfhi, Rabbani, Krishna, Tarun Sai, and Akhil), our team developed **BaitLens**, a privacy-first cybersecurity triage web application in Python and Streamlit designed to help users analyze suspicious URLs and messages (SMS, email, WhatsApp, and social media) before clicking.

Unlike black-box link blockers, our proposed system breaks down *why* an artifact is risky through an explainable **0–100 Cyber Risk Meter**, **Threat Category Classification**, **Confidence Score (%)**, **Domain Intelligence Panel**, and a visual **Why This Was Flagged** timeline.

**Key Highlights:**
- **URL & Domain Intelligence:** Offline Public Suffix List parsing (`tldextract`) to detect raw IP hosts, punycode (`xn--`), risky TLDs, URL shorteners, excessive subdomains, `@` authority tricks, encoded payloads, suspicious file extensions, and homoglyph/fuzzy brand typosquatting (`difflib`).
- **Social Engineering Detection:** Identifies Urgency, Fear, Scarcity, Authority Abuse, Prize Bait, Financial Pressure, Credential Harvesting, and Brand-to-Link Mismatches.
- **Analytics & Reporting:** Includes a session-based Threat Intelligence Dashboard (`st.metric`, `st.bar_chart`, `st.line_chart`), a 6-part Security Awareness Center, and one-click downloadable `.txt` threat reports.
- **Quality Assurance:** Verified collaboratively with `pytest` unit/scenario suites and Streamlit `AppTest` end-to-end UI tests.

All team members contributed to the successful design, development, testing, documentation, and presentation of BaitLens.

**Tech Stack:** Python, Streamlit, `tldextract`, `validators`, `requests`, `pandas`, `pytest`.

---

## 3. GitHub Project Description

**Short Tagline / About Field (<= 160 chars):**  
`Explainable phishing, scam & threat analysis platform in Python & Streamlit by BaitLens Development Team. Score URLs/messages & export threat reports.`

**Extended GitHub Summary:**  
**BaitLens** (*"See the bait before you click."*) is an open-source, zero-API, explainable phishing and social-engineering analyzer implemented by the **BaitLens Development Team** using Python and Streamlit. It evaluates URLs and messages locally to produce a 0–100 Risk Score, 5-tier Verdict, Threat Category, Confidence %, Domain Intelligence, Threat Timeline, live session analytics, and downloadable `.txt` incident reports.

---

## 4. Portfolio Description

### BaitLens — Explainable Phishing, Scam & Threat Analysis Platform

**Team:** BaitLens Development Team (Shaik Samadani Basheer Alfhi, Rabbani, Krishna, Tarun Sai, Akhil)  
**Stack:** Python · Streamlit · `tldextract` · `validators` · `requests` · `pandas` · `pytest`

#### Overview
Phishing and social-engineering scams succeed by hiding technical red flags behind shortened links, lookalike domains, and high-pressure psychological lures. The **BaitLens Development Team** designed and implemented **BaitLens** to make threat triage instant, local, and transparent for everyday users, students, and security workshops—requiring no database, authentication, or paid threat-intelligence APIs.

#### Technical Architecture & Team Engineering
- **Modular Core Pipeline (`core/`):** Decoupled input parsing (`input_parser.py`), URL & domain inspection (`url_analyzer.py`), social-engineering heuristics (`message_analyzer.py`), weighted 70/30 scoring & threat classification (`scoring_engine.py`), actionable defense advice (`advisor.py`), and `.txt` report generation (`report_generator.py`).
- **Security-Minded Design:** Incorporates offline `tldextract` PSL parsing, whole-word regex boundaries to minimize false positives, HTML-escaped custom UI cards to prevent XSS, and SSRF IP validation on optional live HTTP redirect checks.
- **Interactive Cybersecurity UX (`ui/`):** Features a custom dark glassmorphism Streamlit interface with a dynamic Cyber Risk Meter, Domain Intelligence grid, Threat Timeline, session Threat Dashboard charts, and a 6-module Security Awareness Center.
- **Collaborative Validation:** Backed by curated scam/safe datasets, functional testing, a `pytest` unit suite, and Streamlit `AppTest` UI integration checks.

All team members contributed to the successful design, development, testing, documentation, and presentation of BaitLens.
