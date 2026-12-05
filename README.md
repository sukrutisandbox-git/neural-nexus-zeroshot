# NammaShield — Kannada, Kanglish & Multilingual Phishing Risk Analyzer

**NammaShield** (`ನಮ್ಮ ಶೀಲ್ಡ್`) is a beginner-friendly, zero-dependency web application and Python REST API that helps elderly users and families check whether an SMS, WhatsApp, or email message is a **phishing scam**—across **Kannada (`ಕನ್ನಡ`)**, **Kanglish (Romanized Kannada)**, **English**, and **Hindi / Hinglish**.

---

## Table of Contents
1. [Key Features](#key-features)
2. [Architecture Overview](#architecture-overview)
3. [Project Structure](#project-structure)
4. [Prerequisites & Packages](#prerequisites--packages)
5. [Step-by-Step Setup (From 0 to Running Locally)](#step-by-step-setup-from-0-to-running-locally)
6. [How the Risk Analyzer Works](#how-the-risk-analyzer-works)
7. [API Reference](#api-reference)
8. [Running Automated Tests](#running-automated-tests)
9. [Deploying Online (Step-by-Step)](#deploying-online-step-by-step)
10. [Troubleshooting](#troubleshooting)

---

## Key Features

- **Multilingual Scam Detection (`analyzer.py`)**
  - **Kannada (`ಕನ್ನಡ`)**: Detects bank/KYC block threats, OTP/PIN requests, BESCOM/utility disconnection threats, fake Gruha Lakshmi/PM Kisan lures, and digital arrest threats.
  - **Kanglish (Romanized Kannada)**: Normalizes spelling variations (`maadi`/`madi`, `khaate`/`khate`, `takshana`/`taksana`, `aagide`/`agide`) so scams are caught regardless of how words are spelled.
  - **English & Hindi / Hinglish**: Flags `"claim this money, click the link below"` scams, digital arrest/CBI threats, AnyDesk/TeamViewer/APK malware prompts, shortened links (`bit.ly`, `tinyurl.com`), raw IP URLs, suspicious TLDs (`.xyz`, `.top`, `.click`), and lookalike brand domains.
  - **Low False Positives**: Recognizes official domains (`sbi.co.in`, `gov.in`, `bescom.karnataka.gov.in`, etc.) and genuine `"Do not share your OTP"` warnings.
- **Elderly-Friendly Accessible UI (`index.html`, `styles.css`, `app.js`)**
  - **Karnataka Flag Theme**: High-contrast yellow & red header (`Namma` in yellow, `Shield` in red).
  - **Dynamic Threat Background**: Page theme automatically turns **greenish** (`Safe`), **yellow** (`Caution`), or **reddish** (`Danger`) based on the result.
  - **3-Language UI Toggle**: Switch between **ಕನ್ನಡ**, **English**, and **Kanglish** anytime.
  - **Text Size Controls**: `A` (`16px`), `A+` (`20px`), `A++` (`26px`).
  - **Assistive Controls**: One-tap **Paste Message**, browser **Voice Input**, **Read Aloud** (Indian English tone + Kannada fallback), word-by-word harm explanations, and the **1930 National Cyber Crime Helpline** card.

---

## Architecture Overview

NammaShield uses a simple **2-tier client–server architecture** with **zero external libraries**:

```mermaid
flowchart LR
    U["User Browser\n(index.html + styles.css + app.js)"] -->|"GET / , /styles.css , /app.js"| S["Python HTTP Server\n(server.py - ThreadingHTTPServer)"]
    U -->|"POST /api/analyze { message, ui_lang }"| S
    U -->|"GET /api/samples , /api/health"| S
    S -->|"analyze_message()"| A["Multilingual Analyzer Engine\n(analyzer.py)"]
    S -->|"SAMPLE_MESSAGES"| M["Sample Messages\n(samples.py)"]
    A -->|"Optional if GEMINI_API_KEY set"| G["Gemini API\n(urllib.request)"]
```

### Request Flow
1. The user opens `http://127.0.0.1:8000` in a browser. `server.py` serves `index.html`, `styles.css`, and `app.js`.
2. On page load, `app.js` calls `GET /api/samples` to display one-tap example messages.
3. When the user clicks **Check If This Message Is Safe**, `app.js` sends a `POST /api/analyze` JSON request.
4. `server.py` validates the payload (32 KB max) and calls `analyze_message()` in `analyzer.py`.
5. `analyzer.py` detects the languages, runs regex + normalized Kanglish + URL/domain checks, builds `highlight_details` (why each highlighted phrase is harmful), and returns a `0–100` `risk_score` and `risk_level` (`safe`, `caution`, or `danger`).
6. `app.js` updates the whole-page color theme (green / yellow / red), highlights risky phrases, lists per-phrase explanations, and optionally reads the verdict aloud.

---

## Project Structure

| File | Purpose |
| :--- | :--- |
| `analyzer.py` | Core phishing detection engine (`detect_languages`, `normalize_kanglish`, `inspect_urls`, `analyze_message`). |
| `samples.py` | 5 curated demo messages in Kannada, Kanglish, and English (`SAMPLE_MESSAGES`). |
| `server.py` | Zero-dependency Python HTTP server (`ThreadingHTTPServer`) exposing `/api/*` and serving frontend files safely via `ALLOWED_STATIC_FILES`. |
| `index.html` | Elderly-friendly HTML layout, language/font controls, verdict card, and 1930 helpline banner. |
| `styles.css` | Accessible high-contrast Karnataka yellow-red theme, `html.font-*` scaling, and dynamic `theme-safe`/`theme-caution`/`theme-danger` backgrounds. |
| `app.js` | Frontend logic: i18n translations, API calls, phrase highlighting, per-highlight explanations, TTS read-aloud, voice input, and `localStorage` history. |
| `test_analyzer.py` | 18 automated unit and HTTP API integration tests (`unittest`). |
| `app.py` | Legacy placeholder file (not used by `server.py`). |

---

## Prerequisites & Packages

### Required Software
- **Python 3.10 or newer** (includes `http.server`, `json`, `re`, `unicodedata`, `ipaddress`, `urllib`, `unittest`).
- **Git** (to clone the repository).
- A modern web browser (Chrome, Edge, Safari, or Firefox).

### Python / Node Packages Needed
- **None!** NammaShield uses **only Python's built-in standard library** and vanilla HTML/CSS/JavaScript.
  - No `pip install` required.
  - No `npm install` or Node.js build step required.
  - Works 100% offline locally (only Google Fonts in `index.html` uses internet if available, falling back cleanly to system fonts offline).

---

## Step-by-Step Setup (From 0 to Running Locally)

### Step 1: Verify Python and Git are installed
Open a terminal (PowerShell on Windows, Terminal on macOS/Linux):

```powershell
python --version
git --version
```
If Python is missing, download and install it from https://www.python.org/downloads/ (on Windows, check **"Add Python to PATH"** during installation).

### Step 2: Clone the repository
```powershell
git clone https://github.com/sukrutisandbox-git/neural-nexus-zeroshot.git
cd neural-nexus-zeroshot
```

### Step 3: Start the backend + web server
```powershell
python server.py
```
You should see:
```text
NammaShield running at http://127.0.0.1:8000
```

### Step 4: Open the website
Open your browser and visit:
```text
http://127.0.0.1:8000
```

### Optional Environment Variables (Including AI Accuracy Boost)
| Variable | Default | Description |
| :--- | :--- | :--- |
| `HOST` | `127.0.0.1` | Address to bind. Set to `0.0.0.0` when deploying to cloud/VPS. |
| `PORT` | `8000` | Port to listen on. Cloud hosts inject `$PORT` automatically. |
| `GEMINI_API_KEY` | *(unset)* | Optional **Google Gemini API** key (free tier at https://aistudio.google.com) to enable the **Hybrid AI Deep Check** (`hybrid_ai`). |
| `GROQ_API_KEY` | *(unset)* | Optional **Groq API** key (uses `llama-3.3-70b-versatile` by default). |
| `OPENAI_API_KEY` | *(unset)* | Optional **OpenAI** (or OpenAI-compatible) API key. |
| `AI_MODEL` / `GEMINI_MODEL` | `gemini-2.5-flash` | Override the AI model name. |
| `AI_BASE_URL` | OpenAI URL | Override the chat completions URL for custom OpenAI-compatible providers. |

To run locally with Gemini AI enabled:
```powershell
$env:GEMINI_API_KEY="your-api-key-here"
python server.py
```
If no AI key is set (or if offline), NammaShield seamlessly runs in **`rules_only`** mode with zero errors.

---

## How the Risk Analyzer Works

1. **Language & Script Detection (`detect_languages`)**: Checks Unicode ranges (`\u0C80-\u0CFF` for Kannada, `\u0900-\u097F` for Devanagari/Hindi) and marker dictionaries (`KANGLISH_MARKER_WORDS`, `HINGLISH_MARKER_WORDS`).
2. **Kanglish Normalization (`normalize_kanglish`)**: Collapses doubled vowels (`aa→a`, `ee→i`, `oo→u`) and aspirated consonants (`kh→k`, `th→t`, `sh→s`, etc.) so spelling variations match reliably.
3. **Rule Scoring (`SIGNAL_RULES`)**: Evaluates 9 scam categories (OTP/PIN theft, KYC/SIM suspension, urgency, BESCOM/utility cut, digital arrest/police, lottery/claim-money lures, AnyDesk/APK malware, action traps, and bank-mention action impersonation) using `re.IGNORECASE | re.DOTALL` for multi-line messages.
4. **URL Inspection (`inspect_urls`)**: Flags URL shorteners, raw IP URLs, `@` credential tricks, insecure `http://`, `.xyz`/`.top`/`.click` TLDs, Punycode/Cyrillic homoglyphs, `.apk` downloads, and unofficial brand lookalikes.
5. **Safe Context Adjustment**: Reduces false positives if genuine `"Do not share your OTP"` disclaimers and official domains (e.g., `sbi.co.in`, `gov.in`) are present without scam traps.
6. **Final Risk Levels**:
   - **`0 – 24` → `safe`** (Green theme)
   - **`25 – 59` → `caution`** (Yellow theme)
   - **`60 – 100` → `danger`** (Red theme)

---

## API Reference

### `GET /api/health`
Returns server status and supported languages.

### `GET /api/samples`
Returns the 5 built-in sample messages.

### `POST /api/analyze`
Analyzes a message and returns risk score, reasons, highlighted terms, and per-highlight explanations.

**Example Request (PowerShell):**
```powershell
$body = @{
  message = "Nimma BESCOM bill katilla. Ivattu power cut agutte! bit.ly/bescom-pay99"
  ui_lang = "en"
} | ConvertTo-Json

Invoke-RestMethod -Uri "http://127.0.0.1:8000/api/analyze" -Method Post -ContentType "application/json" -Body $body
```

**Example Request (`curl`):**
```bash
curl -X POST http://127.0.0.1:8000/api/analyze \
  -H "Content-Type: application/json" \
  -d '{"message": "To claim this money, click the link below", "ui_lang": "en"}'
```

---

## Running Automated Tests

Run all 18 unit and HTTP integration tests:

```powershell
python -m unittest test_analyzer.py -v
```

Expected output: `Ran 18 tests ... OK`.

---

## Deploying Online (Step-by-Step)

Because `server.py` reads `HOST` and `PORT` from environment variables and needs no third-party packages, you can deploy it directly on any Python hosting provider.

> [!IMPORTANT]
> **Always deploy behind HTTPS in production.** Modern browsers require HTTPS for the **Paste from Clipboard** button and **Voice Input (Microphone)** to work on public websites.

### Option A: Deploy on Render (1-Click Blueprint via `render.yaml`)
The repo already includes `render.yaml`, `requirements.txt`, `runtime.txt`, and `Procfile`, and `server.py` automatically binds `0.0.0.0:$PORT` in cloud environments!
1. Create a free account at https://render.com.
2. Click **New + → Blueprint** (or **Web Service**) and connect your `neural-nexus-zeroshot` GitHub repository.
3. Render reads `render.yaml` automatically (`pip install -r requirements.txt` → `python server.py`, health check `/api/health`).
4. Paste your `GEMINI_API_KEY` when prompted (optional—the app still works offline without it) and deploy for an `https://...onrender.com` URL!

### Option B: Deploy on Railway
1. Connect your GitHub repo at https://railway.app.
2. Railway auto-detects `requirements.txt` + `Procfile` (`web: python server.py`) and injects `$PORT`.
3. Optionally add `GEMINI_API_KEY` under **Variables**.

### Option C: Deploy Anywhere with Docker (`Dockerfile`)
```bash
docker build -t nammashield .
docker run -p 8000:8000 -e GEMINI_API_KEY="your-key" nammashield
```

### Option D: Deploy on a Linux VPS (Ubuntu + systemd + Nginx HTTPS)
1. Clone the repo onto the server (e.g., `/opt/nammashield`).
2. Create a systemd service `/etc/systemd/system/nammashield.service`:
   ```ini
   [Unit]
   Description=NammaShield Phishing Risk Analyzer
   After=network.target

   [Service]
   WorkingDirectory=/opt/nammashield
   Environment="HOST=127.0.0.1"
   Environment="PORT=8000"
   ExecStart=/usr/bin/python3 /opt/nammashield/server.py
   Restart=always

   [Install]
   WantedBy=multi-user.target
   ```
3. Enable and start it:
   ```bash
   sudo systemctl enable --now nammashield
   ```
4. Put **Nginx + Certbot (Let's Encrypt)** in front of `127.0.0.1:8000` so visitors access it over `https://yourdomain.com`.

---

## Troubleshooting

- **Port 8000 is already in use**: Run on another port:
  ```powershell
  $env:PORT=8080; python server.py
  ```
- **Browser shows old UI after editing files**: Hard-refresh with `Ctrl + Shift + R` (Windows) or `Cmd + Shift + R` (macOS).
- **Read Aloud in Kannada falls back to Kanglish/English**: Your OS/browser may not have a local Kannada voice installed. You can install the **Kannada Speech** pack in Windows (`Settings → Time & language → Speech`) or use Microsoft Edge / Chrome online voices; otherwise NammaShield automatically speaks the Kanglish warning in an Indian-toned voice so you still hear the alert.
- **Paste button asks for permission**: Click **Allow** when your browser asks for clipboard access, or simply click inside the text box and press `Ctrl + V` / long-press → **Paste**.

---

## Credits & Acknowledgments

- **AI Analysis Layer**: Powered by **Google Gemini API** (`gemini-2.5-flash` via Google AI Studio), with optional support for Groq (`llama-3.3-70b-versatile`) and OpenAI-compatible APIs.
- **Typography**: `Plus Jakarta Sans` and `Noto Sans Kannada` (Google Fonts).
- **Cyber Safety Helpline Reference**: National Cyber Crime Helpline **1930** (`cybercrime.gov.in`).
