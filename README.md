# NammaShield — Kannada, Kanglish & Multilingual Phishing Risk Analyzer

An elderly-friendly web application and Python REST backend that analyzes suspicious SMS, WhatsApp, and email messages in **Kannada (`ಕನ್ನಡ`)**, **Kanglish (Romanized Kannada)**, **English**, and **Hindi / Hinglish**.

## Key Features

- **Multilingual Phishing Detection (`backend/analyzer.py`)**
  - Detects **Kannada script**, **Kanglish** (with spelling-variant normalization such as `maadi`/`madi`, `khaate`/`khate`, `takshana`/`taksana`), **English**, and **Hindi / Hinglish**.
  - Flags OTP/PIN/CVV theft, fake bank/SIM KYC suspension threats, BESCOM/utility power-cut scams, fake police / "digital arrest" threats, lottery/cashback lures, AnyDesk/TeamViewer/APK malware traps, shortened links (`bit.ly`, `tinyurl.com`), raw IP links, `.xyz`/`.top` scam domains, and homoglyph spoofing.
  - Reduces false positives on legitimate bank alerts that include standard "Do not share your OTP" disclaimers and official domains (`sbi.co.in`, `gov.in`, etc.).
- **Zero-Dependency Python Backend (`backend/server.py`)**
  - Runs with standard Python 3 — no `pip install` or `npm install` required.
  - Endpoints: `GET /api/health`, `GET /api/samples`, `POST /api/analyze`.
  - Optional AI second-opinion enrichment if `GEMINI_API_KEY` is set in the environment.
- **Elderly-Friendly Accessible UI (`frontend/`)**
  - Switchable UI language: **ಕನ್ನಡ (Kannada)**, **English**, and **Kanglish**.
  - Text size controls (`A` / `A+` / `A++`), high-contrast warm theme, large touch targets, and clear traffic-light verdicts (Safe / Caution / Danger).
  - One-tap **Paste Message**, optional **Voice Input**, **Read Aloud (🔊 Listen)** button, highlighted suspicious words/links, and **1930 Cyber Crime Helpline** info.

## How to Run

1. Start the backend server:
   ```powershell
   python backend/server.py
   ```
2. Open your browser to:
   ```
   http://127.0.0.1:8000
   ```

## Run Tests

```powershell
python -m unittest discover -s tests -v
```
