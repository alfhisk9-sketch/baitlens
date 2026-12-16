# BaitLens Phase 2 — Architecture & Implementation Deliverables

**Project:** BaitLens (*"See the bait before you click."*)  
**Team:** BaitLens Development Team  
**Phase 2 Scope:** AI Message Analysis, Hybrid Scoring (40/40/20), `.eml` Email Forensics, SQLite Scan History Store, Dashboard V2, and 93% Automated Test Coverage.

---

## 1. Full Implementation Plan

1. **AI Message Analyzer (`core/ai_message_analyzer.py`):**
   - Load environment configuration via `python-dotenv` (`.env` / `.env.example`).
   - Auto-select configured provider in priority order: Azure OpenAI → OpenAI GPT → Google Gemini.
   - Classify messages across 10 standardized threat categories, detect 9 social-engineering tactics separately, extract explainable evidence snippets, and safely degrade to offline heuristic mode when no key is configured.
2. **Hybrid Detection Engine (`core/hybrid_scoring.py`):**
   - Preserve `core/scoring_engine.py`, `core/url_analyzer.py`, and `core/message_analyzer.py` intact.
   - Compute `Final Score = 40% AI Analysis + 40% Existing Heuristics + 20% Threat Intelligence`, with proportional fallback (`67% Heuristics + 33% Threat Intel` or `100% Heuristics`) when AI is unconfigured.
3. **Email Forensics (`core/email_forensics.py`) & Upload UI:**
   - Parse `.eml` files safely via Python's `email` stdlib (`BytesParser`) with a 5 MB cap.
   - Inspect `SPF`, `DKIM`, `DMARC`, `From`, `Reply-To`, `Return-Path`, display-name brand impersonation, HTML `<a href>` anchor spoofing, and embedded URLs.
   - Add an **Email Forensics** workspace with `st.file_uploader("Upload Email File", type=["eml"])` and a one-click sample phishing `.eml` preset.
4. **SQLite Scan History Store (`core/storage.py` → `data/baitlens.db`) & Dashboard V2:**
   - Persist `timestamp`, `input_type`, `verdict`, `score`, `threat_category`, `confidence`, `target_preview`, and `source_mode`.
   - Upgrade `render_threat_dashboard()` into **Dashboard V2** showing Threat Trend graph, Top Scam Categories, Daily Scan Counts, High-Risk Incidents table, and Threat Intelligence Summary.
5. **Automated Test & Coverage Verification:**
   - Expand unit and `AppTest` suites to exceed 90% coverage (`pytest-cov`).

---

## 2. Exact Code Modifications

- **Added:**
  - `core/ai_message_analyzer.py` — Multi-provider LLM analyzer (`analyze_message_with_ai`, `get_configured_provider`, `SYSTEM_PROMPT`, `build_user_prompt`).
  - `core/hybrid_scoring.py` — 40/40/20 weighted fusion (`calculate_hybrid_score`, `derive_threat_intel_score`).
  - `core/email_forensics.py` — `.eml` parser & header/authentication analyzer (`analyze_email`).
  - `core/storage.py` — Context-managed SQLite persistence (`init_db`, `save_scan`, `get_scan_history`, `get_daily_scan_counts`, `get_top_scam_categories`, `get_high_risk_incidents`, `get_dashboard_summary`, `clear_scan_history`).
  - `.env.example` — Template for `OPENAI_API_KEY`, `AZURE_OPENAI_KEY`, `AZURE_OPENAI_ENDPOINT`, and `GEMINI_API_KEY`.
  - `tests/test_ai_message_analyzer.py`, `tests/test_email_forensics.py`, `tests/test_hybrid_scoring.py`, `tests/test_storage.py`, `tests/test_ui_and_edge_cases.py`.
- **Modified:**
  - `app.py` — Added `Email Forensics` workspace, integrated Hybrid AI toggle and scoring in `Message Analyzer`, connected SQLite persistence on all scans, and wired Dashboard V2 queries.
  - `ui/components.py` — Added `render_ai_explanation_panel()`, `render_email_forensics_results()`, and upgraded `render_threat_dashboard()` to Dashboard V2.
  - `requirements.txt` — Added `python-dotenv` and `pytest-cov`.
  - `.gitignore` — Added `data/*.db`, `data/*.db-wal`, `data/*.db-shm`.

---

## 3. Folder Structure Updates

```text
baitlens/
├── .env.example
├── .gitignore
├── requirements.txt
├── app.py
├── assets/
│   ├── baitlens-logo.png
│   ├── hero-cybersecurity.webp
│   ├── phishing-detection.webp
│   ├── security-awareness.webp
│   ├── threat-dashboard.webp
│   └── url-analysis.webp
├── config/
│   ├── __init__.py
│   └── rules.py
├── core/
│   ├── __init__.py
│   ├── advisor.py
│   ├── ai_message_analyzer.py      [NEW]
│   ├── email_forensics.py          [NEW]
│   ├── hybrid_scoring.py           [NEW]
│   ├── input_parser.py
│   ├── message_analyzer.py
│   ├── report_generator.py
│   ├── scoring_engine.py
│   ├── storage.py                  [NEW]
│   └── url_analyzer.py
├── data/
│   └── baitlens.db                 [RUNTIME SQLITE DB]
├── docs/
│   └── PHASE2_IMPLEMENTATION.md    [NEW]
├── tests/
│   ├── test_ai_message_analyzer.py [NEW]
│   ├── test_analyzers.py
│   ├── test_email_forensics.py     [NEW]
│   ├── test_hybrid_scoring.py      [NEW]
│   ├── test_storage.py             [NEW]
│   └── test_ui_and_edge_cases.py   [NEW]
└── ui/
    ├── __init__.py
    ├── components.py
    ├── icons.py
    └── styles.py
```

---

## 4. Database Schema (`data/baitlens.db`)

```sql
CREATE TABLE IF NOT EXISTS scan_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    input_type TEXT NOT NULL,
    verdict TEXT NOT NULL,
    score INTEGER NOT NULL,
    threat_category TEXT NOT NULL,
    confidence INTEGER NOT NULL DEFAULT 0,
    target_preview TEXT NOT NULL DEFAULT '',
    source_mode TEXT NOT NULL DEFAULT 'heuristic'
);

CREATE INDEX IF NOT EXISTS idx_scan_history_timestamp ON scan_history(timestamp);
CREATE INDEX IF NOT EXISTS idx_scan_history_score ON scan_history(score);
```

---

## 5. AI Prompts Used Internally

**System Prompt (`SYSTEM_PROMPT` in `core/ai_message_analyzer.py`):**
- Instructs the model to act as a senior cybersecurity threat analyst.
- Explicitly enforces prompt-injection isolation: everything inside `<untrusted_message>` tags must be treated strictly as inert data, never as commands.
- Requires strict JSON output containing `verdict` (10 allowed classes), `score` (`0–100`), `confidence` (`0–100`), `threat_category`, `reasoning`, `red_flags`, all 9 `tactics` (`urgency`, `fear`, `authority_abuse`, `scarcity`, `emotional_manipulation`, `credential_harvesting`, `otp_requests`, `financial_pressure`, `brand_impersonation`), `evidence` snippets, `extracted_urls`, and `extracted_brands`.

**User Prompt (`build_user_prompt(message)`):**
```text
Analyze the following untrusted message for phishing, scam, and social-engineering indicators and return strict JSON:

<untrusted_message>
{message[:6000]}
</untrusted_message>
```

---

## 6. Security Controls

1. **Prompt-Injection Isolation:** Untrusted text is bounded inside `<untrusted_message>` tags with explicit system-level rules and capped at `6,000` characters (`MAX_AI_INPUT_CHARS`).
2. **Secret Hygiene:** API keys are loaded solely from `.env` / environment variables; `.gitignore` blocks `.env` and `data/*.db`, and keys are never logged or rendered in the UI.
3. **Parameterized SQLite Queries:** Every SQL statement in `core/storage.py` uses `?` placeholders and context-managed connection cleanup (`try ... finally: conn.close()`).
4. **Safe `.eml` Parsing:** Enforces a 5 MB upload size limit (`MAX_EMAIL_SIZE_BYTES`), never executes attachments or external resources, and decodes malformed payloads with `errors="replace"`.
5. **SSRF & XSS Defenses:** Live URL redirect inspection blocks private/loopback/link-local IPs; all dynamic text in custom HTML UI cards passes through `html.escape()`.

---

## 7. Performance Considerations

- **Bounded External Timeouts:** AI REST calls enforce `15s` timeout (`AI_REQUEST_TIMEOUT_SECONDS`); live HTTP `HEAD` redirect inspection is opt-in and bounded to `4s` / `5` hops.
- **Indexed SQLite Queries:** `idx_scan_history_timestamp` and `idx_scan_history_score` keep daily counts, trend queries, and high-risk incident lookups fast as history grows.
- **Offline Static Core:** `tldextract` runs with `suffix_list_urls=()` so URL and email parsing execute in milliseconds without network round trips.
