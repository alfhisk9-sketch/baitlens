# BaitLens — Project Report

**Project Title:** BaitLens: An Explainable Phishing, Scam and Threat Analysis Platform  
**Tagline:** *"See the bait before you click."*  
**Team Name:** BaitLens Development Team  
**Technology Stack:** Python, Streamlit, `tldextract`, `validators`, `requests`, `pandas`, `pytest`  
**Repository:** `https://github.com/alfhisk9-sketch/baitlens.git`

---

## 1. Abstract

Phishing, smishing, and social-engineering scams represent the most prevalent initial access vectors affecting everyday internet users, students, and small organizations. While enterprise security gateways and commercial threat-intelligence feeds exist, ordinary users frequently encounter suspicious links and urgent messages on personal devices—across SMS, WhatsApp, email, and social media—without transparent tools to evaluate them before clicking. Existing consumer solutions often act as opaque blocklists that output a binary "blocked" or "safe" decision without explaining *why* an artifact is dangerous or *what* psychological manipulation tactics are being used.

**BaitLens** (*"See the bait before you click."*) addresses this gap as an explainable, local-first phishing, scam, and threat analysis platform built with Python and Streamlit. BaitLens inspects both standalone URLs and multi-line messages containing embedded links, extracting structural, lexical, domain-level, and social-engineering signals. Each scan yields a calibrated **0–100 Risk Score**, a five-tier **Verdict** (`Safe`, `Low Risk`, `Suspicious`, `High Risk`, `Likely Scam`), a **Threat Category**, an indicator-corroborated **Confidence Score (%)**, a **Domain Intelligence** profile, a step-by-step **Why This Was Flagged** timeline, actionable **Security Recommendations**, and a downloadable plain-text incident report. Designed without databases, user authentication, or paid external APIs, BaitLens runs immediately on any standard Python environment and pairs live detection with an interactive **Threat Intelligence Dashboard** and **Security Awareness Center**.

---

## 2. Problem Statement

Modern social-engineering attacks exploit human cognitive biases—urgency, fear of account loss, respect for authority, and financial temptation—rather than technical software vulnerabilities alone. Users face three core challenges when confronted with suspicious links or messages:

1. **Lack of Immediate Visibility:** URL shorteners, punycode (`xn--`) homograph domains, excessive subdomains, and brand-impersonating domains make malicious URLs appear legitimate at first glance on mobile or desktop screens.
2. **Opaque Security Verdicts:** Traditional antivirus extensions or link scanners rarely explain the specific indicators behind a warning. Without understanding *why* a link is risky, users frequently bypass warnings or fail to recognize similar attacks later.
3. **High Barrier to Access:** Many threat-analysis platforms require paid API keys, cloud accounts, or complex infrastructure, making them inaccessible for students, hackathon prototypes, educational workshops, and quick personal triage.

There is a clear need for a lightweight, zero-cost, explainable cybersecurity analysis platform that evaluates both technical URL features and human-targeted social-engineering language in real time.

---

## 3. Existing System

In the current cybersecurity ecosystem, users rely on one of three main approaches to verify suspicious links or messages:

- **Browser Built-in Safe Browsing Lists:** Chrome, Edge, and Firefox check visited URLs against reputation databases (such as Google Safe Browsing) to block known malicious domains.
- **Third-Party Threat Reputation Portals:** Services like VirusTotal, URLScan, and commercial email gateways aggregate multi-engine antivirus verdicts or sandbox captures.
- **Manual Inspection:** Security-conscious users manually inspect domain spellings, check for `https://`, or search message text online to see if others have reported a scam.

While effective against *already-cataloged* threats, these approaches leave gaps for newly registered phishing domains and text-only social-engineering scams.

---

## 4. Limitations of Existing System

| Limitation | Impact on End Users |
| :--- | :--- |
| **Zero-Day Blindness in Blocklists** | Newly generated phishing domains (e.g., `secure-bank-login-verify-account.xyz`) often evade reputation lists during the critical first hours of a campaign. |
| **Black-Box Outputs** | Existing tools rarely provide a transparent breakdown of how a risk score was computed or which social-engineering tactics appeared in a message. |
| **API Keys, Quotas & Privacy Concerns** | Submitting private SMS or banking alerts to cloud APIs raises data-privacy concerns and introduces rate limits or subscription costs. |
| **No Combined Text + URL Context** | URL scanners ignore message text (e.g., OTP harvesting or brand-vs-link mismatches), while basic spam filters do not break down domain intelligence for the user. |
| **Limited Educational Value** | Users are not taught to recognize patterns such as typosquatting, suspicious TLDs, or phishing triads for future self-defense. |

---

## 5. Proposed System

**BaitLens** is our proposed system—a modular, explainable, heuristic-driven threat analysis platform developed by the **BaitLens Development Team** to inspect URLs and messages locally on the user's machine. Instead of relying solely on external reputation lookups, the project was implemented by the team using layered static domain heuristics, lexical URL inspection, social-engineering tactic detection, and weighted score aggregation.

Key characteristics of the proposed system include:

- **Dual-Mode Analysis:** Dedicated analyzers for standalone URLs (`core/url_analyzer.py`) and full messages (`core/message_analyzer.py`), with automatic URL extraction (`core/input_parser.py`) to inspect embedded links inside messages.
- **Explainable Scoring & Classification:** Every triggered indicator contributes explicit points documented in `config/rules.py`, allowing users to inspect the exact **Threat Timeline** (`+points` per signal) alongside **Threat Category** and **Confidence %**.
- **Privacy-Preserving & Zero-Cost:** Runs 100% locally in Python with no database, no login, and no paid APIs. An optional bounded read-only HTTP `HEAD` redirect check includes private-IP SSRF guards.
- **Interactive Cybersecurity UX:** Built on Streamlit with a dark cybersecurity theme, glassmorphism KPI cards, a dynamic Cyber Risk Meter, a live session Threat Intelligence Dashboard, downloadable `.txt` reports, and a Security Awareness Center.

---

## 6. Objectives

The primary objectives of the BaitLens project are:

1. **Detect Technical URL Phishing Indicators:** Accurately identify raw IP URLs, punycode domains, suspicious TLDs, URL shorteners, excessive subdomains, `@` host tricks, long/encoded URLs, multi-hyphen domains, suspicious file extensions, redirect parameters, and brand typosquatting.
2. **Detect Social Engineering Tactics in Messages:** Identify urgency, fear/account threats, scarcity, authority abuse, financial pressure, prize bait, credential/OTP requests, and brand-to-link mismatches.
3. **Deliver Explainable Risk Assessment:** Compute a clamped `0–100` Risk Score, clear 5-tier Verdict, Confidence %, Threat Category, and plain-English Risk Reasons and Recommendations.
4. **Provide Visual Threat Intelligence & Reporting:** Offer session analytics charts (`st.bar_chart`, `st.line_chart`) and downloadable `.txt` threat analysis reports.
5. **Promote Cyber Hygiene:** Educate everyday users through an integrated Security Awareness Center explaining common scam mechanics.
6. **Maintain Clean Engineering Standards:** Enforce modular Python architecture, type hints, docstrings, and automated unit/UI test coverage via `pytest` and Streamlit `AppTest`.

---

## 7. System Architecture

BaitLens follows a clean, layered architecture separating configuration (`config/`), business logic (`core/`), presentation (`ui/`), orchestration (`app.py`), and verification (`tests/`):

1. **Presentation Layer (`app.py`, `ui/styles.py`, `ui/components.py`):** Renders the dark glassmorphism dashboard, demo presets, Cyber Risk Meter, Domain Intelligence grid, Threat Timeline, analytics charts, and Security Awareness Center.
2. **Input Parsing Layer (`core/input_parser.py`):** Normalizes text, validates URLs via `validators`, extracts and deduplicates `http://`, `https://`, and `www.` links, and classifies input types (`empty`, `url`, `message`, `message_with_urls`).
3. **Analysis Layer (`core/url_analyzer.py`, `core/message_analyzer.py`):** Runs independent lexical/domain heuristics using `tldextract` and `difflib` for URLs, and boundary-matched keyword and tactic analysis for messages.
4. **Aggregation & Classification Layer (`core/scoring_engine.py`):** Combines URL and message findings (70% URL / 30% message when both exist), clamps the score (`0–100`), assigns Verdict and Severity, classifies the Threat Category, and computes Confidence %.
5. **Advisory & Reporting Layer (`core/advisor.py`, `core/report_generator.py`):** Generates up to 5 deduplicated, context-aware recommendations and formats structured `.txt` threat reports.
6. **Configuration Layer (`config/rules.py`):** Centralizes all scoring weights, thresholds, brand domain mappings, and keyword tuples without application logic.

---

## 8. Technology Stack

| Layer | Technology / Library | Purpose in BaitLens |
| :--- | :--- | :--- |
| **Language** | Python 3 | Core modular backend, heuristics, typing, and testing |
| **Web Framework / UI** | Streamlit | Interactive multi-tab dashboard, metrics, charts, downloads |
| **Domain Parsing** | `tldextract` | Offline Public Suffix List parsing of subdomains, registered domain, and TLD |
| **URL Validation** | `validators` | Reliable URL syntax validation inside input parsing |
| **Network Inspection** | `requests` | Optional bounded, read-only HTTP `HEAD` redirect hop tracing |
| **Data & Charts** | `pandas` | Session scan aggregation and chart series formatting |
| **Testing** | `pytest`, `streamlit.testing.v1.AppTest` | Automated unit, scenario, and UI regression testing |
| **Theme & Styling** | Custom CSS + `.streamlit/config.toml` | Dark cybersecurity palette, glassmorphism cards, Risk Meter |

---

## 9. Functional Modules

### 9.1 `config/rules.py`
Stores all immutable rule definitions: risk weights (`IP_ADDRESS_URL`, `TYPOSQUATTING`, `CREDENTIAL_REQUEST`, `PHISHING_TRIAD_BONUS`, etc.), `SUSPICIOUS_TLDS`, `SUSPICIOUS_FILE_EXTENSIONS`, `URL_SHORTENERS`, `KNOWN_SAFE_DOMAINS`, `TRUSTED_BRAND_DOMAINS`, keyword tuples, `VERDICT_THRESHOLDS`, and `THREAT_CATEGORIES`.

### 9.2 `core/input_parser.py`
Provides `normalize_text()`, `extract_urls()`, `is_url_input()`, `classify_input()`, and `parse_input()`. Automatically converts bare `www.` links to `https://`, strips trailing prose punctuation safely, and deduplicates extracted URLs.

### 9.3 `core/url_analyzer.py`
Implements `analyze_url(url, check_live=False)` using an offline `tldextract.TLDExtract(suffix_list_urls=())` extractor. Evaluates HTTPS transport, IPv4/IPv6 hosts, punycode (`xn--`), risky TLDs, shorteners, subdomain depth, `@` authority tricks, URL length, hyphen abuse, multi-keyword stacking, `difflib` + homoglyph brand typosquatting, query parameter count, percent-encoding obfuscation, redirect query parameters, and dangerous file extensions. Returns `score`, `verdict`, `risk_reasons`, `safe_signals`, `breakdown`, and `domain_intelligence`.

### 9.4 `core/message_analyzer.py`
Implements `analyze_message(text, urls=None)` using whole-word regex boundary matching (`\b...\b`) to avoid false positives on substrings. Detects urgency, account suspension threats, scarcity, authority abuse, credential and OTP requests, banking/financial pressure, lottery/prize lures, crypto scams, generic greetings, and brand-to-link mismatches, while tagging `tactics` (`Urgency`, `Fear`, `Scarcity`, `Authority`, `Prize Bait`, `Financial Pressure`, `Credential Harvesting`).

### 9.5 `core/advisor.py` & `core/report_generator.py`
`generate_recommendations()` maps triggered risk reasons to up to 5 deduplicated actionable defenses, padded with baseline hygiene tips. `generate_text_report()` outputs a clean plain-text report ready for `st.download_button()`.

---

## 10. Risk Scoring Engine

Implemented in `core/scoring_engine.py`, the Risk Scoring Engine ensures deterministic, bounded, and transparent results:

1. **Score Clamping (`clamp_score`):** All raw point totals are rounded and bounded strictly between `0` (`MIN_RISK_SCORE`) and `100` (`MAX_RISK_SCORE`).
2. **Weighted Fusion (`calculate_final_score`):**
   - **URL only:** `Final Score = clamp(url_score)`
   - **Message only:** `Final Score = clamp(message_score)`
   - **Message with embedded URL(s):** Selects the highest-risk extracted URL and blends:
     $$\text{Final Score} = \text{clamp}\big(\text{round}(0.70 \times \text{URL Score} + 0.30 \times \text{Message Score})\big)$$
     Weighting URL risk at 70% reflects that malicious infrastructure carries decisive technical risk even when message phrasing is subtle, while 30% captures social-engineering urgency and credential lures.
3. **Verdict Thresholds (`get_verdict`):**
   - `0–20`: **Safe** (`Low` severity)
   - `21–40`: **Low Risk** (`Guarded` severity)
   - `41–60`: **Suspicious** (`Elevated` severity)
   - `61–80`: **High Risk** (`High` severity)
   - `81–100`: **Likely Scam** (`Critical` severity)
4. **Confidence Calculation (`calculate_confidence`):** Scales confidence (`55%–99%`) as multiple independent risk signals and social-engineering tactics corroborate one another, or `78%–96%` when safe signals (such as HTTPS + `KNOWN_SAFE_DOMAINS`) confirm a benign target.

---

## 11. Threat Classification Engine

The `classify_threat()` function assigns each scan to one of ten structured threat categories based on the highest-priority triggered signals:

1. **OTP Scam** — Triggered when OTP, PIN, CVV, or authentication code harvesting appears.
2. **Crypto Scam** — Triggered by cryptocurrency, airdrop, or seed phrase recovery lures.
3. **Lottery Scam** — Triggered by unsolicited jackpot, winner, or prize claims.
4. **Banking Scam** — Triggered by banking, card, or UPI payment lures.
5. **Financial Fraud** — Triggered by invoice, overdue penalty, or billing pressure indicators.
6. **Brand Impersonation** — Triggered by domain typosquatting or brand-vs-link domain mismatch.
7. **Credential Theft** — Triggered by explicit password, username, or login detail requests.
8. **Phishing** — Triggered by deceptive URL structure (suspicious TLDs, punycode, raw IPs, redirect chains, dangerous extensions).
9. **Social Engineering** — Triggered by psychological manipulation tactics (urgency, fear, scarcity, authority) without a narrower scam subtype.
10. **Safe** — Assigned when risk score is `<= 20` and no risk triggers fired.

---

## 12. Security Awareness Module

The **Security Awareness Center** (`render_security_awareness_center()` in `ui/components.py`) transforms BaitLens from a passive scanner into a proactive learning tool. Organized into six expandable cards with concise explanations and practical *Pro Tips*, it teaches users:

1. **What is Phishing?** — How attackers spoof trusted senders and why registered domains matter more than display names.
2. **What is Typosquatting?** — How lookalike domains (`paypa1.com`, homoglyphs) deceive quick visual checks.
3. **What is OTP Fraud?** — Why legitimate banks and support teams never ask for OTPs, PINs, or seed phrases via links.
4. **What is Social Engineering?** — How urgency, fear, scarcity, and authority override critical thinking.
5. **Common Scam Red Flags** — Practical checklist covering HTTP login pages, `.xyz`/`.tk` TLDs, shorteners, and brand mismatches.
6. **Best Cybersecurity Practices** — Adopting MFA, password managers, and out-of-band verification.

---

## 13. Dashboard Module

The **Threat Dashboard** (`render_threat_dashboard()` in `ui/components.py`) aggregates session-scoped scan telemetry stored in `st.session_state["scan_history"]`:

- **KPI Metrics (`st.metric`):** Total Scans, URLs Analyzed, Messages Analyzed, Average Risk Score, High-Risk Detections (`score >= 61`), and Most Common Threat Category.
- **Threat Distribution (`st.bar_chart`):** Compares scan counts across Verdict tiers.
- **Category Frequency (`st.bar_chart`):** Visualizes which threat categories appear most frequently during testing or workshops.
- **Risk Score Trend (`st.line_chart`):** Tracks risk scores sequentially across scans in the session.
- **Recent Scan Log:** Interactive `st.dataframe` showing timestamps, scan types, masked previews, scores, confidence percentages, verdicts, and threat categories, plus a one-click reset button.

---

## 14. Testing Results

Automated verification was executed in the project virtual environment using `pytest` and Streamlit's `AppTest` framework:

- **Unit & Scenario Suite (`pytest -v`):** **7 / 7 tests passed (`0.47s`):**
  1. `test_input_parser_url_and_message_classification` — PASSED
  2. `test_safe_github_url_verdict` — PASSED (`https://github.com` → `Score: 0/100`, `Safe`)
  3. `test_risky_url_verdict` — PASSED (`http://secure-bank-login-verify-account.xyz` → `Score: 65/100`, `High Risk`)
  4. `test_scam_message_verdict` — PASSED (`URGENT!\nYour account has been suspended.\nVerify your password immediately.` → `Score: 85/100`, `Likely Scam`)
  5. `test_url_analyzer_advanced_indicators` — PASSED (IP host, punycode, shortener, subdomains, `@` trick, typosquatting, parameters, encoding, multiple redirects, `.exe` extension)
  6. `test_message_analyzer_social_engineering_tactics_and_categories` — PASSED (Scarcity, Authority, Financial Pressure, OTP Scam, Lottery/Crypto, Brand-Link Mismatch)
  7. `test_scoring_engine_classification_confidence_and_report` — PASSED (clamping, verdict mapping, threat classification, confidence scaling, breakdown merge, `.txt` report formatting)
- **End-to-End Streamlit UI Test (`AppTest`):** Verified initial render and all 3 interactive demo presets (`Safe URL`, `Risky URL`, `Scam Message`) with `0` exceptions and `3` logged session scans.
- **Live Server Check:** Verified `streamlit run app.py` serving `200 ok` on `/_stcore/health` at `http://localhost:8501`.

---

## 15. Advantages

1. **Transparent & Explainable:** Every point in the Risk Score is mapped to a plain-English reason and a visual Threat Timeline.
2. **Zero Infrastructure Cost:** Requires no database, no login, and no paid threat-intelligence API keys.
3. **Offline-Capable Core:** Static URL and message heuristics run locally without internet access, protecting user privacy.
4. **Unified URL + Message Intelligence:** Catches cross-signal attacks such as brand-to-link mismatches that single-modality tools miss.
5. **Built-in Education & Reporting:** Combines detection with an awareness center and downloadable `.txt` incident reports.

---

## 16. Limitations

1. **Heuristic Rules Cannot Replace Full Sandboxing:** Static lexical checks cannot execute JavaScript inside suspicious pages or inspect dynamic DOM credential forms.
2. **Offline Domain Age Placeholder:** Without live WHOIS/RDAP API integration, newly registered domains cannot be dated automatically in offline mode.
3. **English-Centric Keyword Packs:** Current social-engineering keyword lists target English and common Indian banking terms (`upi`, `net banking`), requiring additional dictionaries for other languages.
4. **Session-Only Analytics:** Because no database is used by design, Threat Dashboard metrics reset when the browser session closes.

---

## 17. Future Scope

1. **Live WHOIS / RDAP & TLS Certificate Inspection:** Flag domains registered within the past 30 days and inspect SSL issuer/expiry metadata.
2. **`.eml` Email Header Forensics:** Allow users to upload raw emails to verify `SPF`, `DKIM`, and `DMARC` alignment and `Reply-To` spoofing.
3. **Optional Local ML / NLP Classifier:** Pair rule-based explanations with a lightweight TF-IDF or transformer classifier for paraphrased phishing messages.
4. **Multilingual Scam Dictionaries & Browser Extension:** Expand keyword packs across regional languages and expose core logic via a FastAPI microservice for browser extensions.

---

## 18. Conclusion

**BaitLens** demonstrates that effective cybersecurity triage does not need to be an expensive black box. By uniting structured domain intelligence, lexical URL analysis, social-engineering tactic detection, weighted scoring, and transparent visual explanations inside a modern Streamlit interface, the BaitLens Development Team delivered a practical platform that empowers users to understand digital threats in seconds and *"see the bait before they click."*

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

All team members contributed to the successful design, development, testing, documentation, and presentation of BaitLens.
