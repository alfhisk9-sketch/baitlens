# BaitLens — 12-Slide Presentation Content

---

## Slide 1: Title Slide
**Slide Title:** BaitLens — Explainable Phishing, Scam & Threat Analysis Platform

- **Tagline:** *"See the bait before you click."*
- **Team Name:** BaitLens Development Team
- **Team Members:** Shaik Samadani Basheer Alfhi, Rabbani, Krishna, Tarun Sai, Akhil
- **Domain:** Cybersecurity / Defensive Threat Intelligence & Awareness
- **Tech Stack:** Python, Streamlit, `tldextract`, `validators`, `requests`
- **Zero-Cost Design:** No database, no authentication, no paid APIs

**Speaker Notes:**  
Welcome everyone. Today our team—the **BaitLens Development Team**—is presenting **BaitLens**, an explainable phishing, scam, and threat analysis platform developed with the mission: *"See the bait before you click."* Everyday users receive suspicious links and urgent messages across SMS, WhatsApp, email, and social media, and our proposed system helps them inspect and understand those threats before taking a risky click.

---

## Slide 2: Problem Statement
**Slide Title:** Why Phishing Still Wins

- **90%+ of security breaches** begin with human-targeted phishing or social engineering
- Attackers disguise malicious links with **shorteners, punycode (`xn--`), risky TLDs, and typosquatting**
- Existing blocklists are **black-box**—they say "Blocked" or "Safe" without explaining *why*
- Newly launched phishing URLs often bypass reputation lists in the first critical hours
- Most scanners require paid APIs, accounts, or send private messages to external servers

**Speaker Notes:**  
Phishing rarely succeeds because software is broken—it succeeds because attackers manipulate human emotion and hide technical clues. When someone gets an urgent SMS saying their bank account is suspended, existing tools either stay silent on brand-new domains or give an opaque warning that users ignore. Users need transparency, not just a black-box block.

---

## Slide 3: Motivation
**Slide Title:** Empowering Everyday Users Through Explainability

- Bridge the gap between **enterprise security tools** and **everyday digital safety**
- Shift from opaque verdicts to **educational, point-by-point transparency**
- Protect user privacy by running **100% locally** without storing messages in a database
- Provide an accessible tool for students, consumers, workshops, and security awareness training
- Build an extensible, modular architecture ready for hackathons and real-world triage

**Speaker Notes:**  
Our motivation was simple: what if a user could paste any suspicious link or message and immediately see *every single red flag*—how many points it added, what psychological tactic was used, and what to do next—without creating an account or paying for an API? That is what turns a one-time warning into lasting cybersecurity awareness.

---

## Slide 4: Proposed Solution
**Slide Title:** Introducing BaitLens

- **Dual-Input Threat Analysis:** Inspects standalone URLs and full messages containing embedded links
- **0–100 Cyber Risk Meter:** Clear 5-tier verdicts (`Safe`, `Low Risk`, `Suspicious`, `High Risk`, `Likely Scam`)
- **Threat Classification & Confidence %:** Identifies 10 threat categories with corroboration-based confidence
- **Explainable Timeline & Domain Panel:** Shows exact point contributions (`+15`, `+20`, `+25`) and domain anatomy
- **Actionable Guidance & Reports:** Up to 5 tailored recommendations plus downloadable `.txt` reports

**Speaker Notes:**  
The team developed BaitLens inside one clean, dark-themed Streamlit dashboard. Users can paste a URL, paste an entire scam message, or click one-click demo buttons. Behind the scenes, our proposed system decomposes the domain, checks social-engineering triggers, computes a transparent score and confidence percentage, and gives concrete steps to stay safe.

---

## Slide 5: System Architecture
**Slide Title:** Modular & Privacy-First Architecture

- **Presentation Layer (`app.py`, `ui/`):** Dark glassmorphism UI, Cyber Risk Meter, charts, and Awareness Center
- **Input Parser (`core/input_parser.py`):** Normalizes text, validates URLs, and deduplicates extracted links
- **Analysis Engines (`url_analyzer.py`, `message_analyzer.py`):** Independent technical + behavioral heuristics
- **Scoring & Classification (`core/scoring_engine.py`):** 70% URL / 30% message blend, Threat Category, Confidence %
- **Advisor & Reports (`advisor.py`, `report_generator.py`):** Recommendations and `.txt` export
- **Rule Knowledge Base (`config/rules.py`):** Centralized weights, thresholds, TLDs, brands, and keywords

**Speaker Notes:**  
Architecturally, BaitLens follows strict separation of concerns. Every weight, keyword list, and threshold lives in `config/rules.py`. The core analyzers have zero UI coupling, which makes them fast, easy to unit-test with `pytest`, and simple to reuse in a future API or browser extension.

---

## Slide 6: URL Analysis Engine
**Slide Title:** Deep Lexical & Domain Intelligence (`core/url_analyzer.py`)

- Offline Public Suffix List parsing via **`tldextract`** (subdomains, registered domain, TLD)
- Detects **Raw IP URLs**, **Punycode (`xn--`)**, **Suspicious TLDs** (`.xyz`, `.tk`, `.top`, `.zip`), and **URL Shorteners**
- Flags **Excessive Subdomains**, **`@` host tricks**, **Long URLs**, **Multiple Hyphens**, and **Keyword Stacking**
- **Brand Typosquatting:** Homoglyph normalization (`0→o`, `1→l`, `rn→m`) + `difflib` fuzzy matching
- **Advanced Checks:** Query parameter count, `%`-encoding obfuscation, redirect params, risky file extensions (`.exe`, `.php`, `.scr`), and optional SSRF-guarded live HTTP `HEAD` redirect tracing

**Speaker Notes:**  
Our URL Analyzer inspects both classic and advanced phishing tricks offline. For example, if an attacker registers `paypa1-secure.xyz` or stacks `login`, `verify`, `secure`, and `account` in a plain HTTP link, BaitLens flags the missing HTTPS, risky TLD, hyphens, keywords, and lookalike domain—and surfaces every detail inside the Domain Intelligence Panel.

---

## Slide 7: Message Analysis Engine
**Slide Title:** Detecting Social Engineering & Scam Tactics (`core/message_analyzer.py`)

- Whole-word boundary matching (`\b...\b`) prevents false positives on harmless substrings
- Detects **7 Social Engineering Tactics:** `Urgency`, `Fear`, `Scarcity`, `Authority`, `Prize Bait`, `Financial Pressure`, `Credential Harvesting`
- Identifies **OTP/PIN/CVV requests**, **Banking & UPI lures**, **Lottery/Prize scams**, and **Crypto seed-phrase scams**
- **Phishing Triad Escalation:** Automatically flags the high-risk combination of Urgency + Account Threat + Credential/OTP lure
- **Brand-Link Mismatch:** Detects when a message names a trusted brand (e.g., PayPal, HDFC, Google) while linking elsewhere

**Speaker Notes:**  
Attackers don't just craft tricky URLs—they craft emotional messages. Our Message Analyzer scans for psychological manipulation tactics and highlights them as Threat Tactics badges. When a message combines urgency, an account suspension threat, and a password or OTP request, our Phishing Triad rule escalates the score immediately into the `Likely Scam` range.

---

## Slide 8: Threat Dashboard
**Slide Title:** Real-Time Threat Intelligence Dashboard

- Tracks session telemetry in `st.session_state["scan_history"]` with zero database overhead
- **6 Live KPI Metrics:** Total Scans, URLs Analyzed, Messages Analyzed, Average Risk Score, High-Risk Detections, Most Common Threat
- **Visual Analytics:**
  - Threat Distribution bar chart (by Verdict)
  - Category Frequency bar chart (by Threat Category)
  - Risk Score Trend line chart across sequential scans
- **Audit Table:** Expandable Recent Scan Log with timestamp, target preview, score, confidence, and category

**Speaker Notes:**  
To give evaluators and SOC learners broader situational awareness, the Threat Dashboard aggregates every scan run during a session. As you test URLs and messages, KPIs and charts update live so you can observe verdict distributions, category spikes, and score trends in real time.

---

## Slide 9: Key Features
**Slide Title:** What Sets BaitLens Apart

- **Cyber Risk Meter:** Visual `0–100` gauge with dynamic verdict colors and emojis
- **Why This Was Flagged Timeline:** Transparent step-by-step additive breakdown (`+25`, `+15`, `+10`)
- **Domain Intelligence Grid:** Structured breakdown of HTTPS, TLD, subdomains, shorteners, and typosquatting
- **Downloadable `.txt` Reports:** One-click export with timestamp, findings, threat category, and advice
- **Security Awareness Center:** 6 interactive learning cards on Phishing, Typosquatting, OTP Fraud, and Defense
- **1-Click Demo Presets:** Instant testing with Safe URL, Risky URL, and Scam Message buttons

**Speaker Notes:**  
Every feature in BaitLens is built around clarity. Instead of forcing a user to guess what a score of 65 means, BaitLens pairs the Risk Meter with a Threat Timeline, Domain Intelligence cards, tailored recommendations, a downloadable incident report, and an Awareness Center.

---

## Slide 10: Results & Screenshots
**Slide Title:** Verified Scenarios & Test Results

- **Test Case 1 — Safe URL (`https://github.com`):** Score **`0/100`**, Verdict **`Safe`**, Threat Category **`Safe`**
- **Test Case 2 — Risky URL (`http://secure-bank-login-verify-account.xyz`):** Score **`65/100`**, Verdict **`High Risk`** (`Suspicious URL Keywords +25`, `Missing HTTPS +15`, `Suspicious TLD +15`, `Multiple Hyphens +10`)
- **Test Case 3 — Scam Message (`URGENT! Your account has been suspended. Verify your password immediately.`):** Score **`85/100`**, Verdict **`Likely Scam`** (`Credential Request +25`, `Phishing Triad +25`, `Account Threat +20`, `Urgency Language +15`)
- **Automated QA:** **7 / 7 `pytest` tests passed (`0.43s`)** + Streamlit `AppTest` end-to-end UI verification passed with 0 exceptions

**Speaker Notes:**  
We validated BaitLens both programmatically and visually. All 7 unit and scenario tests pass in under half a second, and our Streamlit `AppTest` harness confirms all demo flows render cleanly without errors. Here we showcase the live screenshots of the Safe URL, High Risk URL, Likely Scam Message, and Threat Dashboard views.

---

## Slide 11: Future Scope
**Slide Title:** Roadmap & Scalability

- **Live WHOIS / RDAP & TLS Inspection:** Detect newly registered domains (< 30 days) and inspect SSL certificates
- **`.eml` Email Forensics:** Parse email headers for `SPF`, `DKIM`, and `DMARC` spoofing
- **Hybrid ML + Rules Engine:** Pair explainable rules with a lightweight local NLP classifier for paraphrased lures
- **QR Code ("Quishing") Support:** Decode URLs from uploaded QR images before scanning
- **Multilingual Packs & Browser Extension:** Regional scam dictionaries and a FastAPI wrapper for browser protection

**Speaker Notes:**  
Because our core analyzers are cleanly decoupled from Streamlit, BaitLens is built to grow. In future releases, we can plug in live RDAP domain-age lookups, `.eml` email header parsing, QR code scanning, multilingual keyword packs, and a browser extension backed by the exact same scoring engine.

---

## Slide 12: Thank You
**Slide Title:** Thank You — Questions & Live Demo

- **Project:** BaitLens — *"See the bait before you click."*
- **Team:** BaitLens Development Team (Shaik Samadani Basheer Alfhi, Rabbani, Krishna, Tarun Sai, Akhil)
- **Repository:** `https://github.com/alfhisk9-sketch/baitlens`
- **Live Local App:** `streamlit run app.py`
- **Key Takeaway:** Transparent, zero-cost, privacy-preserving threat analysis for everyone

**Speaker Notes:**  
Thank you for your time and attention. BaitLens proves that cybersecurity tools can be lightweight, private, and genuinely educational while catching real phishing and social-engineering patterns. All team members contributed to the successful design, development, testing, documentation, and presentation of BaitLens, and our team would be happy to walk through a live demo or answer your questions.

---

## Team Members

**Team Name:** BaitLens Development Team

1. **Shaik Samadani Basheer Alfhi**
2. **Rabbani**
3. **Krishna**
4. **Tarun Sai**
5. **Akhil**

## Team Contribution

- **Shaik Samadani Basheer Alfhi:** Project Architecture, Threat Detection Logic, Streamlit Development, GitHub Repository Management, Testing & Integration
- **Rabbani:** Research & Requirement Analysis, Scam and Phishing Data Collection, Testing Support
- **Krishna:** Documentation, Presentation Preparation, UI Feedback
- **Tarun Sai:** Feature Validation, Sample Dataset Collection, Functional Testing
- **Akhil:** Security Awareness Content, Report Review, Demo Preparation Support

All team members contributed to the successful design, development, testing, documentation, and presentation of BaitLens.
