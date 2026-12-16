# BaitLens — Future Scope & Roadmap

**Prepared by:** BaitLens Development Team  

While our proposed system delivers a complete, zero-cost, explainable triage platform today, the team has outlined several targeted enhancements to elevate BaitLens into a broader defensive toolkit in future iterations.

---

## 1. Short-Term Enhancements (Post-Hackathon)

1. **Live WHOIS / RDAP Domain Age Lookup**
   - Replace the offline domain age placeholder with optional RDAP queries to flag newly registered domains (< 30 days old), a strong signal for disposable phishing kits.
2. **TLS / SSL Certificate Inspection**
   - Inspect certificate issuer, validity window, and Subject Alternative Names (SANs) when live inspection is enabled.
3. **`.eml` Email File Upload & Header Forensics**
   - Parse raw `.eml` uploads to check `SPF`, `DKIM`, `DMARC` authentication results, `From` vs. `Reply-To` mismatches, and hidden HTML `<a href>` anchor text vs. displayed text discrepancies.

---

## 2. Mid-Term Enhancements

4. **Lightweight Local NLP / ML Phishing Classifier**
   - Combine deterministic rule scores with a local TF-IDF / scikit-learn or quantized small language model classifier to detect paraphrased social-engineering lures that avoid exact keywords.
5. **Multilingual Scam Dictionaries**
   - Extend `config/rules.py` with regional-language urgency, banking, and OTP keyword packs (e.g., Hindi, Spanish, French) to protect non-English-speaking users.
6. **QR Code ("Quishing") Scanner**
   - Allow users to upload screenshots or QR code images, decode embedded URLs locally, and route them directly through `url_analyzer.py`.

---

## 3. Long-Term Vision

7. **Browser Extension & Mobile Share-Sheet Companion**
   - Package BaitLens core modules behind a lightweight local FastAPI endpoint so a browser extension or mobile client can inspect links right-click or pre-tap.
8. **Optional Threat Feed Integration**
   - Provide an opt-in plugin hook for free community feeds (such as OpenPhish or PhishTank local caches) while preserving offline-first operation.
9. **PDF & JSON Incident Reports**
   - Expand `core/report_generator.py` to export STIX-friendly JSON indicators or formatted PDF summaries for SOC teams and academic submissions.
