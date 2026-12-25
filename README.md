# Kaagaz — Photo bhejo, samajh jao

Kaagaz is a **Telegram bot + landing page** powered by **6 Sarvam AI products** to turn Indian bills, bank letters, and government notices into **calibrated risk scores, plain-language explanations, editable reply drafts (3 tones), `.ics` calendar invites, scheduled reminders, live translations (11 Indian languages), and spoken audio**.

## 6-Model Sarvam AI Pipeline

| Stage | Product | Model | Purpose |
|---|---|---|---|
| 1 | **Document AI** | `sarvam-vision-v1` | Parses PDF, PNG, JPEG, and TIFF files in memory (magic-byte verified; never written to disk) |
| 2 | **Sarvam Prism** | `sarvam-prism` | Calibrated probabilities for category, urgency, scam risk, OTP/credential risk, and severity (0–4) |
| 3 | **Sarvam 105B** | `sarvam-105b-conversations` | Structured summaries, due/reminder dates, grounded follow-up Q&A, and 3-tone reply drafts |
| 4 | **Mayura Translate** | `mayura:v1` | Live translation into 11 Indian languages (`modern-colloquial` mode) |
| 5 | **Bulbul** | `bulbul:v4-flash` | Natural spoken MP3 explanations and scheduled voice reminders |
| 6 | **Saaras** | `saaras:v4` | Auto-detect speech-to-text for Telegram voice-note Q&A |

## Features

- **11 Indian languages:** Hindi, English, Kannada, Tamil, Telugu, Bengali, Gujarati, Malayalam, Marathi, Odia, Punjabi
- **Tap-to-switch Telegram UI:** inline language keyboard with instant re-translate + voice replay
- **Voice-note Q&A:** reply to any bill on Telegram with a voice note asking questions in your language
- **One-tap actions:** `⏰ Remind me` (SQLite persisted + automatic text & voice alerts), `📅 Calendar (.ics)` (RFC 5545 with 1-day-prior alarm), `✍️ Formal / WhatsApp / Dispute` tone switcher, and `🚨 Warn family` (`1930` cybercrime helpline card on high-risk notices)
- **Zero extra runtime dependencies:** only `sarvamai` (uses built-in `node:crypto` and `node:sqlite`)

## Quick Start

Requires **Node.js 22.5+** (or 20.6+ without SQLite reminders).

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

### Telegram Bot Setup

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
  Register `https://your-domain.com/telegram/webhook` with Telegram `setWebhook` using the same `secret_token`.

Commands: `/start`, `/lang`, `/reminders`, `/help`.

## Docker

```bash
docker build -t kaagaz .
docker run --rm -p 3000:3000 --env-file .env -v kaagaz-data:/app/data kaagaz
```

## Security Model

- **Browser ↔ Server:** Ephemeral **ECDH P-256** key exchange, **HKDF-SHA256** directional keys, **AES-256-GCM** with cross-endpoint AAD domain separation (`analyze`, `translate`, `rewrite`, `tts`), ±60s timestamps, and strict non-evicting nonce replay protection.
- **Upload & File Safety:** Magic-byte validation (`PDF`, `PNG`, `JPEG`, `TIFF`), base64 length checked before decoding, streamed byte-capped Telegram downloads, canonical path + `fs.realpath` symlink-escape protection, in-memory processing only.
- **API & Web Hardening:** Strict CSP (no `'unsafe-inline'`), zero `innerHTML`, `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy: no-referrer`, `COOP`/`CORP`, `HSTS` on TLS 1.3, exact `Content-Type` validation, `Origin`/`Sec-Fetch-Site` CSRF checks, per-IP/per-chat rate limiters, constant-time webhook secret verification (`crypto.timingSafeEqual`), and automatic secret redaction in error logs.
- **Prompt-Injection Defense:** Untrusted document text and voice transcripts are delimited inside `<document>` / `<question>` tags; LLM JSON output is schema-validated server-side.
- **Honest Boundary:** Sarvam AI and Telegram cloud APIs necessarily receive plaintext over HTTPS to OCR, score, summarize, translate, synthesize speech, and deliver messages. Always deploy behind HTTPS/TLS beyond localhost.

## Project Structure

```text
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
├── tests/security.test.js  # Built-in node:test suite (12 tests)
├── Dockerfile              # Hardened non-root Alpine image
└── .env.example            # Safe configuration template
```

## License

[MIT](LICENSE)
