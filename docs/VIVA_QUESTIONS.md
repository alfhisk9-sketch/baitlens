# BaitLens — 30 Likely Viva Questions & Answers

### Section A: Python & Architecture

**1. Why did you structure BaitLens into `config/`, `core/`, `ui/`, and `tests/` instead of putting everything in `app.py`?**  
Separating configuration (`config/rules.py`), business logic (`core/`), presentation (`ui/`), and tests (`tests/`) follows separation of concerns. It keeps `core/` independent of Streamlit so analyzers can be unit-tested directly with `pytest` or reused later in a CLI or REST API without rewriting logic.

**2. Why are all weights, keywords, and thresholds stored in `config/rules.py`?**  
Centralizing rules in `config/rules.py` eliminates magic numbers across modules. Security analysts or developers can tune thresholds, add new suspicious TLDs, or expand brand lists in one file without touching analyzer code.

**3. How do you ensure type safety and maintainability in Python?**  
All core functions use Python `typing` annotations (`Dict`, `List`, `Optional`, `Tuple`, `Any`), concise docstrings, small single-purpose helper functions, and defensive coercion for malformed or `None` inputs.

**4. Why did you use `re` with `\b` word boundaries in `core/message_analyzer.py`?**  
Short scam keywords like `otp`, `pin`, `won`, or `bank` can appear inside normal words (e.g., `opinion`, `wonderful`, `riverbank`). Wrapping keywords in `\b...\b` word boundaries prevents false positives on harmless substrings.

**5. How does `core/input_parser.py` handle bare `www.` URLs or trailing punctuation in messages?**  
`extract_urls()` strips trailing prose punctuation (like `.`, `,`, `!`, `?`, and unmatched `)`) via `_strip_trailing_punctuation()`, automatically prepends `https://` to bare `www.` domains, validates candidates with `validators.url()` and `urllib.parse.urlparse()`, and deduplicates them while preserving first-seen order.

---

### Section B: Streamlit & UI/UX

**6. How does Streamlit execute `app.py` on user interaction, and how did you handle demo buttons safely?**  
Streamlit re-runs `app.py` top-to-bottom on every widget interaction. Modifying a widget's `st.session_state` key after the widget renders raises a `StreamlitAPIException`. BaitLens solves this using `on_click` callbacks (`_load_url_demo` and `_load_message_demo`) that update `st.session_state` *before* the text input or text area is instantiated.

**7. Why does BaitLens store `last_url_scan` and `last_message_scan` in `st.session_state`?**  
Clicking `st.download_button()` triggers a Streamlit script rerun. Storing the latest scan results in `st.session_state` keeps the Cyber Risk Meter, Domain Intelligence, and Threat Timeline visible after downloading a `.txt` report.

**8. How did you implement the dark cybersecurity theme and glassmorphism UI?**  
We combined `.streamlit/config.toml` (native dark color palette) with custom CSS injected via `ui/styles.py` (`apply_cyber_theme()`), using translucent `rgba()` panels with `backdrop-filter: blur()`, monospace metrics (`JetBrains Mono`), and responsive CSS grids.

**9. How do you prevent HTML injection / XSS inside custom Streamlit HTML cards?**  
Every dynamic or user-derived string rendered inside `st.markdown(..., unsafe_allow_html=True)` in `ui/components.py` is sanitized with Python's built-in `html.escape()` first.

**10. How did you test the Streamlit UI without manually clicking every time?**  
We used Streamlit's native testing framework `streamlit.testing.v1.AppTest` to programmatically load `app.py`, click all three demo buttons (`demo_safe_url_btn`, `demo_risky_url_btn`, `demo_scam_msg_btn`), assert zero exceptions, and verify 3 scans were recorded in `st.session_state["scan_history"]`.

---

### Section C: Cybersecurity & Phishing Detection

**11. What is phishing, and how does it differ from smishing?**  
Phishing uses deceptive emails or websites to steal credentials or sensitive data, while smishing (SMS phishing) delivers deceptive links or lures via mobile text messages. BaitLens analyzes both URLs and SMS/chat text.

**12. Why are raw IP address URLs (e.g., `http://192.168.1.10/login`) suspicious?**  
Legitimate consumer services use registered domain names backed by DNS and TLS certificates. Attackers sometimes host phishing kits on raw IP addresses to avoid domain registration checks or bypass simple domain filters.

**13. What is a punycode (`xn--`) domain and why is it dangerous?**  
Punycode encodes Internationalized Domain Names (IDNs) into ASCII starting with `xn--`. Attackers abuse visually identical Unicode characters from other alphabets (homograph attacks, e.g., Cyrillic `а` instead of Latin `a`) to spoof trusted brands.

**14. Why does BaitLens flag suspicious TLDs like `.xyz`, `.tk`, `.top`, and `.zip`?**  
Low-cost or lightly moderated top-level domains experience disproportionately high phishing and spam abuse. `.zip` in particular can also confuse users into mistaking a domain name for an archive file.

**15. Why is an `@` symbol inside a URL authority (`https://google.com@evil.xyz`) a classic phishing trick?**  
Per URL syntax (`scheme://userinfo@host`), browsers treat everything before `@` as optional userinfo and actually connect to the host *after* `@` (`evil.xyz`), fooling users who only glance at the beginning of the URL.

**16. How does URL shortener detection help protect users?**  
Shorteners like `bit.ly` or `tinyurl.com` hide the true destination domain until clicked. BaitLens flags shorteners and advises users to expand links before visiting them—and offers an optional bounded live `HEAD` redirect check.

**17. What security safeguard did you add to the optional live HTTP redirect check?**  
`_inspect_live_redirects()` in `core/url_analyzer.py` resolves the hostname first via `_is_public_hostname()` and blocks private, loopback (`127.0.0.1`), link-local (`169.254.x.x`), multicast, and reserved IP ranges to prevent Server-Side Request Forgery (SSRF), while capping redirects (`MAX_REDIRECT_HOPS = 5`) and timeouts (`4s`).

---

### Section D: URL Analysis & Domain Intelligence

**18. Why did you choose `tldextract` instead of `string.split(".")` to parse domains?**  
Splitting on `.` fails on multi-part public suffixes like `.co.uk`, `.co.in`, or `.com.au`. `tldextract` uses the Public Suffix List (PSL) to accurately separate `subdomain`, `domain`, and `suffix` (TLD).

**19. Why does `core/url_analyzer.py` initialize `tldextract.TLDExtract(suffix_list_urls=())`?**  
Passing `suffix_list_urls=()` forces `tldextract` to use its bundled offline PSL snapshot instead of attempting an external HTTP download on cold start, keeping static analysis fast and reliable offline.

**20. How does BaitLens detect brand typosquatting?**  
`_check_typosquatting()` first skips official brand domains (`KNOWN_SAFE_DOMAINS` / `_TARGET_BRANDS`), then normalizes common lookalike substitutions (`0→o`, `1→l`, `3→e`, `rn→m`, `vv→w`) and checks both substring embedding (e.g., `paypal-secure`) and `difflib.SequenceMatcher` similarity (`>= 0.80`).

**21. Why does BaitLens check query parameter count, percent-encoding, and file extensions?**  
Phishing and malware links often pack tracking/exfiltration tokens into many query parameters (`> 3`), hide payloads or `@` symbols using `%`-encoding (`%40`, `%25`), use open-redirect parameters (`?redirect=https://...`), or link directly to risky extensions like `.exe`, `.scr`, `.zip`, or `.php`.

**22. How does the Domain Intelligence Panel handle domain age without paid APIs?**  
In offline mode, `domain_intelligence["domain_age"]` explicitly reports `"WHOIS lookup unavailable in offline mode"` rather than fabricating an age, keeping all outputs honest while reserving a structured slot for future RDAP integration.

---

### Section E: Risk Scoring, Threat Classification & Intelligence

**23. How does `calculate_final_score()` combine URL and message analysis?**  
If only a URL or only a message is analyzed, its score is used directly. When a message contains extracted URLs, BaitLens takes the highest-risk URL result and computes `round(0.70 * url_score + 0.30 * message_score)`, clamped between `0` and `100`.

**24. Why weight URL risk at 70% and message risk at 30% when both are present?**  
Malicious infrastructure (typosquatted domain, IP host, risky TLD, unencrypted login) is a strong technical indicator even in short messages, whereas benign links inside an urgent-sounding legitimate alert (like a real bank notification) shouldn't immediately score `Likely Scam` solely on text tone.

**25. What is the "Phishing Triad" rule in `core/message_analyzer.py`?**  
When a single message simultaneously contains **Urgency** (`urgent`, `immediately`), **Account Threat** (`suspended`, `locked`), and **Credential/OTP Harvesting** (`password`, `otp`), it receives a `+25` `PHISHING_TRIAD_BONUS`, reflecting the sharp jump in real-world phishing probability when all three manipulation levers co-occur.

**26. How does `calculate_confidence()` compute Confidence %?**  
Confidence is not a static constant: when risk signals fire, it starts at a `52%` baseline and increases with each corroborating indicator (`+9%`), social-engineering tactic (`+4%`), and score magnitude (`+15%` of score), capped at `99%`. For clean scans with `0` triggers, safe signals (`HTTPS`, known safe domain) raise confidence up to `96%`.

**27. How does `classify_threat()` choose one primary Threat Category when multiple signals exist?**  
It applies a deterministic specificity hierarchy—checking high-specificity scams first (`OTP Scam`, `Crypto Scam`, `Lottery Scam`, `Banking Scam`, `Financial Fraud`, `Brand Impersonation`, `Credential Theft`), then broader `Phishing` or `Social Engineering`, and defaulting to `Safe` when no triggers exist and score `<= 20`.

**28. What are the 5 Verdict Thresholds in BaitLens?**  
`Safe` (`0–20`), `Low Risk` (`21–40`), `Suspicious` (`41–60`), `High Risk` (`61–80`), and `Likely Scam` (`81–100`).

**29. How does the Threat Dashboard work without a database?**  
Each completed scan appends a compact summary dictionary to `st.session_state["scan_history"]`. `render_threat_dashboard()` converts that list into a `pandas.DataFrame` to compute KPIs and render `st.bar_chart` and `st.line_chart` visualizations for the active session.

**30. What are the main limitations of a rule-based heuristic analyzer like BaitLens, and how would you address them?**  
Rule-based heuristics cannot inspect JavaScript-rendered login forms, decode obfuscated landing pages without visiting them, or catch every paraphrased scam outside predefined keyword lists. Future iterations can pair BaitLens's explainable rules with `.eml` header forensics (`SPF`/`DKIM`/`DMARC`), live RDAP domain-age checks, and a lightweight local ML classifier.
