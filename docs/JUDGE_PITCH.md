# BaitLens — Judge & Elevator Pitches

---

## 30-Second Pitch

**Problem:** Over 90% of cyberattacks start with phishing or social-engineering messages, yet existing link checkers are opaque black boxes that rarely explain why something is dangerous—and zero-day scam domains slip past static blocklists.  
**Solution:** **BaitLens** (*"See the bait before you click."*) is an explainable, local-first threat analysis platform built with Python and Streamlit that scores both URLs and messages on a `0–100` Cyber Risk Meter.  
**Innovation & Impact:** With zero databases, auth, or paid APIs, BaitLens pairs domain intelligence and social-engineering tactic detection with a transparent Threat Timeline and Security Awareness Center—empowering everyday users to spot scams before clicking.

---

## 1-Minute Pitch

Every day, students, employees, and families receive urgent texts or emails claiming their bank account is suspended or asking them to verify a password or OTP. Traditional security tools either miss brand-new phishing domains or simply say "Blocked" without teaching users what went wrong.

**BaitLens** solves this by acting as an **Explainable Phishing, Scam, and Threat Analysis Platform**. Users paste any suspicious URL or message—across SMS, email, WhatsApp, or social media—and immediately receive a `0–100` Risk Score, a 5-tier Verdict, Confidence %, Threat Category, and a visual **Why This Was Flagged** timeline.

Unlike cloud-only scanners, BaitLens runs 100% locally in Python with `tldextract` and `validators`, protecting user privacy with zero paid APIs. It combines technical URL heuristics (like punycode, typosquatting, risky TLDs, and redirect chains) with psychological tactic detection (Urgency, Fear, Authority, Credential Harvesting) and includes a live Threat Dashboard, `.txt` report exports, and a Security Awareness Center. BaitLens doesn't just block threats—it builds cyber-resilient users.

---

## 3-Minute Pitch

### Problem
Social engineering is the number-one entry point for account takeovers and financial fraud. Attackers combine deceptive links—using high-abuse TLDs like `.xyz`, URL shorteners, punycode homographs, and brand typosquatting—with psychological triggers like urgency, fear of account suspension, and authority impersonation. Existing consumer tools rely heavily on external reputation blocklists, which suffer from three flaws: newly created phishing links often aren't listed yet, submitting personal messages to third-party APIs raises privacy concerns, and black-box warnings fail to educate users on *why* a message is dangerous.

### Solution
The **BaitLens Development Team** built **BaitLens** (*"See the bait before you click."*), a complete, privacy-preserving threat analysis platform powered by Python and Streamlit. Users can inspect either standalone URLs or full messages with embedded links. Our proposed system extracts and deduplicates links automatically, then runs two specialized engines:
1. **URL & Domain Intelligence Engine:** Decomposes domains offline via `tldextract` to flag raw IPs, punycode, risky TLDs, shorteners, subdomain abuse, `@` tricks, query parameter bloat, encoded obfuscation, suspicious file extensions, and lookalike typosquatting against major brands.
2. **Social Engineering Message Engine:** Uses boundary-safe pattern matching to detect 7 manipulation tactics—Urgency, Fear, Scarcity, Authority, Prize Bait, Financial Pressure, and Credential Harvesting—plus brand-to-link mismatches and high-risk Phishing Triads.

### Innovation
What makes BaitLens stand out is **explainability plus accessibility**:
- When both a message and a URL are present, our Scoring Engine blends them (`70%` URL risk, `30%` message risk), classifies the attack into one of 10 Threat Categories (such as `OTP Scam`, `Credential Theft`, or `Brand Impersonation`), and computes an indicator-corroborated Confidence %.
- Every point is visualized in a **Cyber Risk Meter**, **Domain Intelligence Panel**, and **Why This Was Flagged** timeline.
- Users also get a live session **Threat Intelligence Dashboard**, downloadable `.txt` incident reports, and an integrated **Security Awareness Center**—all with zero database, zero login, and zero paid APIs.

### Impact
BaitLens turns cybersecurity triage into a transparent, 5-second habit. Whether used by students in a lab, attendees at a security workshop, or everyday users double-checking a suspicious bank SMS, BaitLens helps people *see the bait before they click*—preventing credential theft while teaching lasting digital hygiene.
