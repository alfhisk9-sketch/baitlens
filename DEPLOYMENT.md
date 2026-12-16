# BaitLens — Deployment Guide

**Project:** BaitLens (*"See the bait before you click."*)  
**Repository:** `https://github.com/alfhisk9-sketch/baitlens`  
**Team:** BaitLens Development Team

---

## 1. Hosting Platform

**Primary Recommended Platform (Option A): Streamlit Community Cloud (Free Tier)**  
- Native zero-config hosting for Streamlit applications directly from a public GitHub repository.
- Automatic HTTPS, custom `*.streamlit.app` public URL, and automatic redeployment on every `git push` to `main`.
- No database, environment secrets, or paid APIs required.

**Verified Repository & Entry Point Readiness:**
- **Repository Visibility:** Public (`https://github.com/alfhisk9-sketch/baitlens`)
- **Branch:** `main`
- **Main File Path (Entry Point):** `app.py`
- **Dependencies:** `requirements.txt` (`streamlit`, `validators`, `tldextract`, `requests`, `pandas`, `pytest`)
- **Theme Configuration:** `.streamlit/config.toml`
- **Hardcoded Local Paths:** None (verified across all 15 `.py` files)

---

## 2. Deployment Steps

### Option A: Streamlit Community Cloud (Recommended — Free)

1. Open **[https://share.streamlit.io](https://share.streamlit.io)** in your browser.
2. Click **Sign in with GitHub** (or **Continue with GitHub**) and authorize the **Streamlit Community Cloud** GitHub OAuth app when prompted.
3. Click **Create app** (top right) → choose **Deploy a public app from GitHub** (or **Yup, I have an app**).
4. Configure the deployment form with these exact settings:
   - **Repository:** `alfhisk9-sketch/baitlens`
   - **Branch:** `main`
   - **Main file path:** `app.py`
   - **App URL (optional custom subdomain):** e.g., `baitlens` (yields `https://baitlens.streamlit.app` if available, or an auto-generated `*.streamlit.app` URL)
5. *(Optional)* Click **Advanced settings...** and select **Python 3.12** (recommended stable runtime; no Secrets are required).
6. Click **Deploy!** and wait 1–2 minutes for `pip install -r requirements.txt` and app startup to complete.

---

### Option B: Railway (Alternative)

1. Sign in at **[https://railway.app](https://railway.app)** with GitHub.
2. Click **New Project** → **Deploy from GitHub repo** → select `alfhisk9-sketch/baitlens`.
3. Set the Start Command in service settings:
   ```bash
   streamlit run app.py --server.port $PORT --server.address 0.0.0.0 --server.headless true
   ```
4. Generate a public domain under **Settings → Networking → Generate Domain**.

---

### Option C: Render (Alternative)

1. Sign in at **[https://render.com](https://render.com)** with GitHub.
2. Click **New +** → **Web Service** → connect `alfhisk9-sketch/baitlens` (`main` branch).
3. Configure:
   - **Runtime:** `Python 3`
   - **Build Command:** `pip install -r requirements.txt`
   - **Start Command:** `streamlit run app.py --server.port $PORT --server.address 0.0.0.0 --server.headless true`
4. Choose the **Free** instance type and click **Create Web Service**.

---

## 3. Recommended Environment Settings

| Setting | Value / Guidance |
| :--- | :--- |
| **Python Version** | `3.11` or `3.12` (recommended on Streamlit Cloud; tested locally on `3.14.7`) |
| **Secrets / API Keys** | None required (BaitLens uses zero paid APIs or databases) |
| **Theme Config** | Automatically loaded from `.streamlit/config.toml` |
| **Usage Stats** | Disabled via `[browser] gatherUsageStats = false` |
| **Live Redirect Toggle** | Defaults to `False` in UI; optional bounded HTTP `HEAD` check uses a 4s timeout and SSRF private-IP guard |

---

## 4. Troubleshooting

| Issue | Cause | Fix |
| :--- | :--- | :--- |
| **`ModuleNotFoundError` on cloud startup** | Missing dependency in `requirements.txt` | Verify `requirements.txt` is at repo root and includes `streamlit`, `validators`, `tldextract`, `requests`, `pandas`, `pytest`. |
| **App does not reflect latest code** | Browser or Streamlit Cloud cache | In Streamlit Cloud, open **Manage app → Reboot app**; ensure changes were pushed to `main`. |
| **App shows "Zzz / Sleeping" screen** | Free tier inactivity timeout on Streamlit Cloud or Render | Click **Yes, get this app back up!** (takes ~15–30 seconds to wake). |
| **Live redirect check fails for a URL** | Target site blocks `HEAD` requests, times out (>4s), or resolves to a non-public IP | Expected defensive behavior; static URL & Domain Intelligence analysis still completes cleanly. |
| **Port binding error on Railway/Render** | Hardcoded port `8501` instead of platform `$PORT` | Ensure the start command uses `--server.port $PORT --server.address 0.0.0.0`. |

---

## 5. Update Workflow

Whenever the **BaitLens Development Team** updates code or rules:

1. Run local tests and UI verification before pushing:
   ```bash
   pytest -v
   ```
2. Stage, commit, and push to `main`:
   ```bash
   git add .
   git commit -m "Describe your update"
   git push origin main
   ```
3. **Streamlit Community Cloud** automatically detects the push to `main` and redeploys the live URL within ~1 minute.
