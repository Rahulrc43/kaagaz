<p align="center">
  <img src="./assets/sarvam-hackathon-banner.jpg" alt="Sarvam Year-End Hackathon — Rahul rc (@_rhl.xi)" width="100%" />
</p>

<h1 align="center">📄 Kaagaz — Photo bhejo, samajh jao</h1>

<p align="center">
  <b>Explain Indian bills, bank letters, and government notices aloud in 11 languages — with scam detection, reply drafts, calendar invites, scheduled reminders, and voice-note Q&amp;A.</b>
</p>

<p align="center">
  <a href="https://t.me/Kaam_ki_baatein_Bot"><img src="https://img.shields.io/badge/Telegram-@Kaam__ki__baatein__Bot-26A5E4?style=flat-square&logo=telegram&logoColor=white" alt="Telegram Bot" /></a>
  <img src="https://img.shields.io/badge/Sarvam%20AI-6%20Models-F97316?style=flat-square" alt="6 Sarvam AI Models" />
  <img src="https://img.shields.io/badge/Node.js-%E2%89%A522.13-339933?style=flat-square&logo=node.js&logoColor=white" alt="Node.js 22.13+" />
  <img src="https://img.shields.io/badge/Tests-12%2F12%20passing-22C55E?style=flat-square" alt="12/12 tests passing" />
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue?style=flat-square" alt="MIT License" /></a>
</p>

<p align="center">
  <a href="#-6-model-sarvam-ai-pipeline">Architecture</a> ·
  <a href="#-features">Features</a> ·
  <a href="#-quick-start">Quick Start</a> ·
  <a href="#-telegram-bot-setup">Telegram Setup</a> ·
  <a href="#-security-model">Security</a>
</p>

---

## Built for the Sarvam Year-End Hackathon

Kaagaz is built for everyday people in India who put off dealing with confusing electricity bills, bank KYC letters, and government notices — turning intimidating paperwork into clear voice explanations and one-tap actions right inside Telegram.

> **Try the bot:** [t.me/Kaam_ki_baatein_Bot](https://t.me/Kaam_ki_baatein_Bot)

---

## 🔄 6-Model Sarvam AI Pipeline

```mermaid
flowchart LR
    U["User (Telegram / Web)<br/>Photo · PDF · Text · Voice"] --> D["Document AI<br/>sarvam-vision-v1"]
    D --> P["Sarvam Prism<br/>sarvam-prism"]
    P --> C["Sarvam 105B<br/>sarvam-105b-conversations"]
    C --> M["Mayura Translate<br/>mayura:v1"]
    M --> B["Bulbul TTS<br/>bulbul:v4-flash"]
    U -. "Follow-up voice note" .-> S["Saaras STT<br/>saaras:v4"]
    S -. "Grounded Q&A" .-> C
    B --> O["Summary · Scam % · Reply Draft<br/>.ics Calendar · SQLite Reminder · MP3"]
```

| Stage | Sarvam Product | Model | Purpose |
|---|---|---|---|
| 1 | **Document AI** | `sarvam-vision-v1` | Parses PDF, PNG, JPEG, and TIFF files in memory (magic-byte verified; never written to disk) |
| 2 | **Sarvam Prism** | `sarvam-prism` | Calibrated probabilities for category, urgency, scam risk, OTP/credential risk, and severity (0–4) |
| 3 | **Sarvam 105B** | `sarvam-105b-conversations` | Structured summaries, due/reminder dates, grounded follow-up Q&A, and 3-tone reply drafts |
| 4 | **Mayura Translate** | `mayura:v1` | Live translation into 11 Indian languages (`modern-colloquial` mode) |
| 5 | **Bulbul** | `bulbul:v4-flash` | Natural spoken MP3 explanations and scheduled voice reminders |
| 6 | **Saaras** | `saaras:v4` | Auto-detect speech-to-text for Telegram voice-note Q&A |

---

## ✨ Features

- **11 Indian languages:** Hindi, English, Kannada, Tamil, Telugu, Bengali, Gujarati, Malayalam, Marathi, Odia, Punjabi
- **Tap-to-switch Telegram UI:** inline language keyboard with instant re-translate and voice replay for the last document
- **Voice-note Q&A:** reply to any bill on Telegram with a voice note asking questions in your language (`Saaras` → `105B` → `Mayura` → `Bulbul`)
- **One-tap actions:**
  - `⏰ Remind me` — SQLite-persisted reminder with automatic **text + spoken MP3 alerts** (1 day before due date)
  - `📅 Calendar (.ics)` — RFC 5545 calendar invite with a 1-day-prior alarm
  - `✍️ Formal` / `💬 WhatsApp` / `⚖️ Dispute` — live reply draft tone switcher
  - `🚨 Warn family` — forwardable scam warning card referencing India's official **Cybercrime Helpline `1930`** (`cybercrime.gov.in`)
- **Zero extra runtime dependencies:** only `sarvamai` (uses built-in `node:crypto` and `node:sqlite`)

---

## 🚀 Quick Start

Requires **Node.js ≥ 22.13.0** (for native `--env-file` and unflagged `node:sqlite`).

```bash
git clone https://github.com/Rahulrc43/kaagaz.git
cd kaagaz
cp .env.example .env
# Add your SARVAM_API_KEY (and optional TELEGRAM_BOT_TOKEN) to .env
npm ci
npm test
npm start
```

Open `http://127.0.0.1:3000`.

### 🐳 Docker

```bash
docker build -t kaagaz .
docker run --rm -p 3000:3000 --env-file .env -v kaagaz-data:/app/data kaagaz
```

---

## 🤖 Telegram Bot Setup

- **Localhost (long-polling, no public URL needed):**
  ```env
  TELEGRAM_BOT_TOKEN=your_bot_token
  TELEGRAM_POLLING=true
  TELEGRAM_DEFAULT_LANGUAGE=hi-IN
  ```
- **Production (HTTPS webhook):**
  ```env
  TELEGRAM_BOT_TOKEN=your_bot_token
  TELEGRAM_WEBHOOK_SECRET=your_random_32char_secret
  TELEGRAM_POLLING=false
  ```
  Register `https://your-domain.com/telegram/webhook` with Telegram's `setWebhook` API using the same `secret_token`.

**Bot commands:** `/start` · `/lang` · `/reminders` · `/help`

---

## 🔐 Security Model

- **Browser ↔ Server:** Ephemeral **ECDH P-256** key exchange, **HKDF-SHA256** directional keys, **AES-256-GCM** with cross-endpoint AAD domain separation (`analyze`, `translate`, `rewrite`, `tts`), ±60s timestamps, and non-evicting nonce replay protection.
- **Upload & File Safety:** Magic-byte validation (`PDF`, `PNG`, `JPEG`, `TIFF`), base64 length checks before decoding, streamed byte-capped Telegram downloads, canonical path + `fs.realpath` symlink-escape protection, in-memory processing only.
- **API & Web Hardening:** Strict CSP (no `'unsafe-inline'`), zero `innerHTML`, `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy: no-referrer`, `COOP`/`CORP`, `HSTS` on TLS 1.3, exact `Content-Type` checks, `Origin`/`Sec-Fetch-Site` CSRF defense, per-IP/per-chat rate limiters, constant-time webhook secret verification (`crypto.timingSafeEqual`), and automatic secret redaction in logs.
- **Prompt-Injection Defense:** Untrusted document text and voice transcripts are delimited inside `<document>` / `<question>` tags; LLM JSON output is schema-validated server-side.
- **Honest Boundary:** Sarvam AI and Telegram cloud APIs necessarily receive plaintext over HTTPS to OCR, score, summarize, translate, synthesize speech, and deliver messages. Always deploy behind HTTPS/TLS beyond localhost.

---

## 📁 Project Structure

```text
├── assets/                 # README banner media
├── public/                 # Neo-brutalist landing page (strict CSP, no inline JS/CSS)
├── src/
│   ├── server.js           # HTTP/HTTPS (TLS 1.3) server + graceful shutdown
│   ├── config.js           # Validated environment config
│   ├── router.js           # Hardened API, webhook & static router
│   ├── data/               # 11 languages, Prism categories & raw example texts
│   ├── security/           # ECDH/AES-GCM, magic-byte validation, headers, rate limiter
│   ├── services/           # Sarvam SDK wrapper, pipeline, SQLite reminders, Telegram bot
│   └── utils/              # Date parsing & RFC 5545 .ics calendar generator
├── scripts/test-chat.js    # Minimal Sarvam chat completion check
├── tests/security.test.js  # Built-in node:test suite (12/12 passing)
├── Dockerfile              # Hardened non-root Alpine image
└── .env.example            # Safe configuration template
```

---

<p align="center">
  Made with ❤️ for the <b>Sarvam Year-End Hackathon</b> by <b>Rahul rc</b> (<a href="https://github.com/Rahulrc43">@Rahulrc43</a> · @_rhl.xi) · <a href="./LICENSE">MIT License</a>
</p>
