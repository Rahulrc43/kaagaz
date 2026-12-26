<p align="center">
  <img src="./assets/sarvam-hackathon-banner.jpg" alt="Sarvam Year-End Hackathon — Rahul rc (@_rhl.xi)" width="100%" />
</p>

<h1 align="center">📄 Kaagaz — Photo bhejo, samajh jao</h1>

<p align="center">
  <b>Explain Indian bills, bank letters, and government notices aloud in 11 languages — with scam checks, AI voice-clone detection, Family Voice Mode, Token Factory second opinions, dictated reminders, reply drafts, calendar invites, and voice-note Q&amp;A.</b>
</p>

<p align="center">
  <a href="https://kaagaz-tzhh.onrender.com"><img src="https://img.shields.io/badge/Live%20App-kaagaz--tzhh.onrender.com-22C55E?style=flat-square" alt="Live Web App" /></a>
  <a href="https://t.me/Kaam_ki_baatein_Bot"><img src="https://img.shields.io/badge/Telegram-@Kaam__ki__baatein__Bot-26A5E4?style=flat-square&logo=telegram&logoColor=white" alt="Telegram Bot" /></a>
  <img src="https://img.shields.io/badge/Sarvam%20AI-9%20Live%20APIs%20%2B%202%20Companions-F97316?style=flat-square" alt="Sarvam AI Products" />
  <img src="https://img.shields.io/badge/Node.js-%E2%89%A522.13-339933?style=flat-square&logo=node.js&logoColor=white" alt="Node.js 22.13+" />
  <img src="https://img.shields.io/badge/Tests-16%2F16%20passing-22C55E?style=flat-square" alt="16/16 tests passing" />
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue?style=flat-square" alt="MIT License" /></a>
</p>

<p align="center">
  <a href="#-updates">Updates</a> ·
  <a href="#-sarvam-ai-stack">Sarvam Stack</a> ·
  <a href="#-bot-commands--actions">Commands</a> ·
  <a href="#-quick-start">Quick Start</a> ·
  <a href="#-security-model">Security</a>
</p>

---

## Built for the Sarvam Year-End Hackathon (`Resolution 06: Call Family More`)

Kaagaz helps parents, elders, and families independently understand confusing electricity bills, bank KYC letters, and notices — turning stressful paperwork into clear explanations in a **familiar family voice**, instant scam warnings, and one-tap actions right inside Telegram.

> **Live Web App:** [kaagaz-tzhh.onrender.com](https://kaagaz-tzhh.onrender.com) · **Try the Bot:** [t.me/Kaam_ki_baatein_Bot](https://t.me/Kaam_ki_baatein_Bot)

---

## 🆕 Updates

- **Live Website Voice Guide (`🎙️ Ask Kaagaz`)** — Interactive Sarvam voice agent built directly into the website (`Saaras v4` → `Sarvam 105B` → `Mayura` → `Bulbul v4 Flash` over ECDH + AES-256-GCM). Speak or type in 5 languages to learn what Kaagaz does, how Telegram commands work, and how your data stays safe.
- **Trusted Family Circle (`/family` + `/myid`)** — Link up to 5 trusted family members on Telegram; whenever a high-risk scam or OTP letter arrives, Kaagaz automatically alerts each member in *their* preferred Indian language along with India's `1930` helpline.
- **Elder Mode (`/simple`)** — One-tap mode for parents and elders: shorter, calmer, jargon-free explanations paired with a gentler `0.85×` speaking pace across Bulbul and Family Voice audio.
- **Smart Reminder Actions (`✅ Mark Paid` & `💤 Snooze 3h`)** — Reminder alerts now include interactive buttons to mark a bill paid or snooze the alert for 3 hours straight inside Telegram (SQLite-backed).
- **Content Studio Family Voice & Scam Check** — Consent-gated Family Voice cloning (`/voice`) and free AI voice-clone watermark detection (`/verify`).
- **Dictate & Token Factory Second Opinion** — `/dictate` turns messy speech into clean notes and auto-saved reminders; `🔍 Second opinion` runs an independent `gemma4` review on any bill.
- **Full 11-Language Inline Picker & Hardened Cloud Deploy** — Tap-to-switch language keyboard, live HTTPS webhook deployment on Render, strict CSP, and ECDH + AES-256-GCM encrypted demo API.

---

## 🔄 Sarvam AI Stack (9 Live APIs + 2 Companion Integrations)

```mermaid
flowchart LR
    U["User (Telegram / Web)<br/>Photo · PDF · Text · Voice"] --> D["Document AI<br/>sarvam-vision-v1"]
    D --> P["Sarvam Prism<br/>sarvam-prism"]
    P --> C["Sarvam 105B<br/>sarvam-105b-conversations"]
    C --> TF["Token Factory<br/>gemma4 (2nd Opinion)"]
    C --> M["Mayura Translate<br/>mayura:v1"]
    M --> B["Bulbul / Content Studio<br/>bulbul:v4-flash & IVC"]
    U -. "Voice Q&A" .-> S["Saaras STT<br/>saaras:v4"]
    U -. "/dictate note" .-> DI["Dictate<br/>dictate-v1"]
    U -. "/verify voice" .-> WM["Content Studio<br/>Watermark Detect"]
    S -. "Grounded Q&A" .-> C
    B --> O["Summary · Scam % · Drafts · .ics<br/>SQLite Reminders · Family Voice MP3"]
```

| # | Sarvam Product | Model / Endpoint | Status | Role in Kaagaz |
|---|---|---|---|---|
| 1 | **Document AI** | `sarvam-vision-v1` | **Live API** | Parses PDF, PNG, JPEG, TIFF in memory (magic-byte verified) |
| 2 | **Sarvam Prism** | `sarvam-prism` | **Live API** | Calibrated urgency, scam risk, OTP risk, category & severity (0–4) |
| 3 | **Sarvam 105B** | `sarvam-105b-conversations` | **Live API** | Structured summaries, due dates, Q&A & 3-tone reply drafts |
| 4 | **Mayura Translate** | `mayura:v1` | **Live API** | Live translation into 11 Indian languages (`modern-colloquial`) |
| 5 | **Bulbul** | `bulbul:v4-flash` | **Live API** | Natural spoken MP3 explanations & reminders |
| 6 | **Saaras** | `saaras:v4` | **Live API** | Auto-detect voice-note Q&A (Telegram) & website **Voice Guide** (`🎙️ Ask Kaagaz`) |
| 7 | **Token Factory** | `gemma4` + `listModelsV2` | **Live API** | Independent **Second Opinion** review (`🔍` button) & `/models` |
| 8 | **Dictate** | `dictate-v1` | **Live API** | `/dictate` cleans rambling speech & auto-saves structured reminders |
| 9 | **Content Studio** | `voiceCloning` + `detectWatermark` | **Live API** | **Family Voice Mode** (`/voice`, consent-gated) & **AI voice scam check** (`/verify`, free) |
| 10 | **Voice Agents** | Samvaad (`src/services/voiceAgent.js`) | Env-gated hook | Optional outbound reminder calls via `/phone +91...` (needs Samvaad dashboard agent + telephony) |
| 11 | **Cowork** | `cowork/AGENT.md` + `agent.json` | Companion config | Ready-to-import Weekly Family Bills Digest agent for Indus Cowork |

---

## ✨ Bot Commands & Actions

- **Send a photo / PDF / pasted text** → full analysis, risk score, reply draft, and spoken explanation
- **Send a voice note** → follow-up Q&A grounded in the last document (`Saaras` → `105B` → `Mayura` → `Bulbul` / Family Voice)
- **`/lang`** — tap-to-switch inline keyboard across **11 Indian languages** (`HI`, `EN`, `KN`, `TA`, `TE`, `BN`, `GU`, `ML`, `MR`, `OD`, `PA`)
- **`/dictate`** — turn messy speech into clean text + auto-saved bill reminders
- **`/verify`** — check suspicious forwarded voice notes for AI voice-clone watermark + scam/OTP risk
- **`/voice`** — record a consented 10–15s clip so explanations play in a familiar family voice (`/voice off` deletes it)
- **`/family`** — manage your Trusted Family Circle (up to 5 members auto-alerted on high-risk scams in *their* language)
- **`/myid`** — print your Telegram chat ID so family members can add you with `/family add <id>`
- **`/simple`** — toggle **Elder Mode** (`on` / `off`) for shorter, jargon-free summaries and calmer `0.85×` voice playback
- **`/models`** — inspect live served **Token Factory** models
- **`/reminders`** — view or delete SQLite-persisted reminders
- **`/phone +91...`** — opt in to outbound **Samvaad** reminder calls (`/phone off` removes it)
- **Inline buttons:** `⏰ Remind me` · `✅ Mark Paid` · `💤 Snooze 3h` · `📅 Calendar (.ics)` · `✍️ Formal / WhatsApp / Dispute` · `🔍 Second opinion` · `🚨 Warn family (1930)`

---

## 🚀 Quick Start

Requires **Node.js ≥ 22.13.0** (native `--env-file` and unflagged `node:sqlite`). Zero extra runtime dependencies beyond `sarvamai`.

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

## 🔐 Security Model

- **Browser ↔ Server:** Ephemeral **ECDH P-256**, **HKDF-SHA256** directional keys, **AES-256-GCM** with cross-endpoint AAD domain separation (`analyze`, `translate`, `rewrite`, `review`, `tts`), ±60s timestamps, and non-evicting nonce replay protection.
- **Upload & File Safety:** Magic-byte validation (`PDF`, `PNG`, `JPEG`, `TIFF`), base64 length checked before decoding, streamed byte-capped Telegram downloads, `fs.realpath` symlink-escape protection, in-memory processing only.
- **API & Web Hardening:** Strict CSP (no `'unsafe-inline'`), zero `innerHTML`, `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy: no-referrer`, `COOP`/`CORP`, `HSTS` on TLS 1.3, exact `Content-Type` validation, `Origin`/`Sec-Fetch-Site` CSRF defense, per-IP/per-chat rate limiters, constant-time webhook secret verification (`crypto.timingSafeEqual`), and secret redaction in logs.
- **Privacy & Consent:** Family Voice cloning and phone numbers are strictly opt-in and deletable anytime (`/voice off`, `/phone off`). In-memory document text expires after 30 minutes.
- **Honest Boundary:** Sarvam AI and Telegram cloud APIs necessarily receive plaintext over HTTPS to OCR, score, summarize, translate, synthesize audio, and deliver messages. Always deploy behind HTTPS/TLS beyond localhost.

---

<p align="center">
  Made with ❤️ for the <b>Sarvam Year-End Hackathon</b> by <b>Rahul rc</b> (<a href="https://github.com/Rahulrc43">@Rahulrc43</a> · @_rhl.xi) · <a href="./LICENSE">MIT License</a>
</p>
