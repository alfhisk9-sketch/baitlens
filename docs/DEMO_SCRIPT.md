# BaitLens — 3-Minute Live Demo Script

**Total Duration:** 3 minutes (180 seconds)  
**Setup Before Starting:**  
1. Start BaitLens locally: `.\.venv\Scripts\streamlit.exe run app.py`  
2. Open `http://localhost:8501` in a browser with the **URL Analyzer** tab active.

---

## 0:00 – 0:30 | Hook & Platform Overview (30 seconds)

**What to Do:** Show the Hero Header and Sidebar briefly.  
**What to Say:**  
> "Hi everyone! We are the **BaitLens Development Team**, and this is **BaitLens** — *'See the bait before you click.'* Over 90% of breaches start with phishing or social engineering, yet most link scanners give an opaque 'Blocked' or 'Safe' label without teaching users why. BaitLens is our proposed system—a 100% local, zero-cost, explainable threat analysis platform developed by the team in Python and Streamlit with no databases, no login, and no paid APIs. Let's run through three live cases in under three minutes."

---

## 0:30 – 1:10 | Demo 1: Safe URL (`https://github.com`) (40 seconds)

**What to Do:**  
1. On the **URL Analyzer** tab, click the **🛡️ Safe URL** demo button.  
2. Point to the Cyber Risk Meter, KPI cards, Domain Intelligence panel, and Safe Signals expander.

**What Happens:**  
- Input populates with `https://github.com` and triggers `analyze_url()` + `calculate_final_score()`.
- **Indicators Triggered:** No risk flags trigger. Positive signals detect `HTTPS` encryption and match `github.com` against `KNOWN_SAFE_DOMAINS`.
- **Score Calculation:** `0` risk points → clamped to **`0/100`**, Confidence **`94%`**, Threat Category **`Safe`**, Severity **`Low`**.
- **Why the Verdict is `Safe`:** Because the score falls within `0–20` (`SAFE` threshold) and multiple positive trust signals confirm an encrypted, known legitimate domain.

**What to Say:**  
> "First, let's test a trusted site by clicking **Safe URL**, which loads `https://github.com`. Immediately, the Cyber Risk Meter turns green at **0/100 — Safe** with high confidence. Notice the **Domain Intelligence** panel confirms HTTPS is active, the TLD is `.com`, and zero suspicious keywords or typosquatting indicators appear."

---

## 1:10 – 1:55 | Demo 2: Risky URL (`http://secure-bank-login-verify-account.xyz`) (45 seconds)

**What to Do:**  
1. Click the **🚨 Risky URL** demo button.  
2. Scroll through the Cyber Risk Meter, Domain Intelligence panel, and **Why This Was Flagged — Threat Timeline**.

**What Happens:**  
- Input populates with `http://secure-bank-login-verify-account.xyz`.
- **Indicators Triggered:**
  1. `Missing HTTPS` → **`+15`** (unencrypted `http://`)
  2. `Suspicious TLD` → **`+15`** (`.xyz` is in `SUSPICIOUS_TLDS`)
  3. `Multiple Hyphens` → **`+10`** (4 hyphens in domain name)
  4. `Suspicious URL Keywords` → **`+25`** (`login`, `verify`, `secure`, `account` — 4 stacked keywords: `+10` base + `3 × 5` bonus)
- **Score Calculation:** `15 + 15 + 10 + 25 = 65/100`.
- **Why the Verdict Changes to `High Risk`:** `65` falls inside the `61–80` (`HIGH_RISK`) band, turning the Risk Meter red (`🔴 65/100`), classifying the threat as **`Phishing`** (`High` severity), and generating targeted recommendations.

**What to Say:**  
> "Now let's test a classic phishing URL by clicking **Risky URL**. Immediately, the Risk Meter jumps to **🔴 65/100 — High Risk**. Look at the **Threat Timeline**—you can see the exact math: `+15` for missing HTTPS, `+15` for the high-abuse `.xyz` TLD, `+10` for 4 hyphens in the domain, and `+25` for stacking four sensitive keywords (`login`, `verify`, `secure`, `account`). Users don't just see a red warning—they see *why* it scored 65."

---

## 1:55 – 2:40 | Demo 3: Scam Message (45 seconds)

**What to Do:**  
1. Switch to the **💬 Message Analyzer** tab.  
2. Click the **☠️ Scam Message** demo button, which loads:
   ```text
   URGENT!

   Your account has been suspended.

   Verify your password immediately.
   ```
3. Highlight the **Threat Tactics Used** badges, Cyber Risk Meter, Recommendations, and click **📄 Download Threat Analysis Report (.txt)**.

**What Happens:**  
- `analyze_message()` runs whole-word regex checks and tactic detection.
- **Indicators Triggered:**
  1. `Urgency Language` (`urgent`, `immediately`) → **`+15`** (Tactic: `Urgency`)
  2. `Account Threat` (`suspended`) → **`+20`** (Tactic: `Fear`)
  3. `Credential Request` (`password`) → **`+25`** (Tactic: `Credential Harvesting`)
  4. `Phishing Triad (Urgency + Threat + Credential Lure)` → **`+25`** (compound escalation because all three manipulation pillars appear together)
- **Score Calculation:** `15 + 20 + 25 + 25 = 85/100`.
- **Why the Verdict Changes to `Likely Scam`:** `85` falls in `81–100` (`LIKELY_SCAM`), shifting the meter to **`☠️ 85/100 — Likely Scam`** (`Critical` severity, **`Credential Theft`** category, **`99%`** confidence), and surfacing advice like *"Never enter passwords through links received in emails or messages."*

**What to Say:**  
> "Next, let's switch to **Message Analyzer** and click **Scam Message**. Here there isn't even a link—it's pure social engineering. BaitLens identifies three psychological tactics—**Urgency**, **Fear**, and **Credential Harvesting**—and triggers our **Phishing Triad** rule, pushing the score to **☠️ 85/100 — Likely Scam** with 99% confidence. With one click, the user can also export a complete `.txt` incident report."

---

## 2:40 – 3:00 | Wrap-Up: Threat Dashboard & Awareness Center (20 seconds)

**What to Do:**  
1. Click the **📊 Threat Dashboard** tab to show the 3 live scans (`Total Scans: 3`, `Average Risk Score: 50.0 / 100`, verdict & category bar charts, trend line).  
2. Briefly click **🎓 Security Awareness** to show the 6 educational cards.

**What to Say:**  
> "Finally, all scans automatically feed into our **Threat Dashboard** showing live metrics, verdict distributions, and score trends—and our **Security Awareness** tab teaches users how phishing, typosquatting, and OTP fraud work. That's **BaitLens**: fast, transparent, privacy-first threat analysis. Thank you!"
