# BaitLens — System Architecture

**Developed by:** BaitLens Development Team  

BaitLens is designed around a stateless, modular pipeline developed by the team to separate configuration, parsing, threat analysis, scoring, advisory generation, and presentation.

---

## 1. End-to-End Processing Flow

```mermaid
flowchart TD
    U["User (URL or Message Input)"] --> UI["Streamlit UI (app.py & ui/components.py)"]
    UI --> PARSER["Input Parser (core/input_parser.py)"]
    PARSER --> ENGINE["Analysis Engine Orchestration"]
    ENGINE --> URL["URL Analyzer (core/url_analyzer.py)"]
    ENGINE --> MSG["Message Analyzer (core/message_analyzer.py)"]
    URL --> SCORE["Scoring Engine (core/scoring_engine.py)"]
    MSG --> SCORE
    SCORE --> CLASS["Threat Classification & Confidence (scoring_engine.py)"]
    CLASS --> ADV["Advisor Engine & Report Builder (advisor.py / report_generator.py)"]
    ADV --> DASH["Results Dashboard, Risk Meter & Threat Timeline"]
```

---

## 2. Layered Component Architecture

```mermaid
flowchart LR
    subgraph Presentation["Presentation Layer"]
        APP["app.py"]
        STYLES["ui/styles.py"]
        COMP["ui/components.py"]
    end

    subgraph Core["Core Analysis Pipeline"]
        INP["core/input_parser.py"]
        URLA["core/url_analyzer.py"]
        MSGA["core/message_analyzer.py"]
        SCOR["core/scoring_engine.py"]
        ADVS["core/advisor.py"]
        REPT["core/report_generator.py"]
    end

    subgraph Config["Rule Knowledge Base"]
        RULES["config/rules.py"]
    end

    APP --> STYLES
    APP --> COMP
    APP --> INP
    APP --> URLA
    APP --> MSGA
    APP --> SCOR
    APP --> ADVS
    APP --> REPT

    URLA --> RULES
    MSGA --> RULES
    SCOR --> RULES
```

---

## 3. Sequence Flow for Combined Message + URL Analysis

```mermaid
sequenceDiagram
    participant User
    participant UI as "Streamlit UI (app.py)"
    participant Parser as "input_parser.py"
    participant Msg as "message_analyzer.py"
    participant Url as "url_analyzer.py"
    participant Score as "scoring_engine.py"
    participant Adv as "advisor.py"

    User->>UI: Paste message or URL and click Analyze
    UI->>Parser: extract_urls(input_text)
    Parser-->>UI: Deduplicated URLs list
    UI->>Msg: analyze_message(text, urls)
    Msg-->>UI: Message score, breakdown, tactics
    loop For each extracted URL
        UI->>Url: analyze_url(url, check_live)
        Url-->>UI: URL score, breakdown, domain_intelligence
    end
    UI->>Score: calculate_final_score(highest_url_result, message_results)
    Score-->>UI: Final Score (70/30 blend), Verdict, Category, Confidence
    UI->>Adv: generate_recommendations(risk_reasons)
    Adv-->>UI: Up to 5 tailored recommendations
    UI-->>User: Render Cyber Risk Meter, Domain Panel, Timeline & Report Download
```

---

## 4. Architectural Principles

1. **Zero Persistence / Privacy First:** No database or user accounts; session history exists strictly in `st.session_state["scan_history"]`.
2. **Offline-Safe Heuristics:** `tldextract` runs with `suffix_list_urls=()` so static inspections never stall on network fetches.
3. **SSRF Protection on Live Checks:** Optional live HTTP `HEAD` redirect inspection validates resolved host IPs and blocks private, loopback, link-local, multicast, and reserved IP ranges.
4. **Centralized Rule Governance:** All weights, keyword tuples, brand mappings, and thresholds reside in `config/rules.py`, keeping analyzer logic clean and tunable.
