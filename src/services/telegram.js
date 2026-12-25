import crypto from "node:crypto";
import { ALLOWED_LANGUAGE_CODES, LANGUAGES } from "../data/languages.js";
import { validateUploadedDocument } from "../security/fileValidation.js";
import { generateBillReminderIcs } from "../utils/calendar.js";
import { parseDueDate } from "../utils/dates.js";

const SHORT_LANG_MAP = Object.freeze({
  hi: "hi-IN",
  en: "en-IN",
  kn: "kn-IN",
  ta: "ta-IN",
  te: "te-IN",
  bn: "bn-IN",
  gu: "gu-IN",
  ml: "ml-IN",
  mr: "mr-IN",
  od: "od-IN",
  or: "od-IN",
  pa: "pa-IN",
});

const ALLOWED_TONES = new Set(["formal", "whatsapp", "dispute"]);
const SAFE_TG_FILE_PATH_RE = /^[A-Za-z0-9_./-]+$/;
const LAST_RESULT_TTL_MS = 30 * 60 * 1000;
const DIGITS_ONLY_RE = /^\d+$/;

const ALLOWED_AUDIO_EXTS = new Map([
  [".ogg", "audio/ogg"],
  [".oga", "audio/ogg"],
  [".opus", "audio/opus"],
  [".mp3", "audio/mpeg"],
  [".m4a", "audio/mp4"],
  [".wav", "audio/wav"],
  [".webm", "audio/webm"],
]);

export function verifyWebhookSecret(provided, expected) {
  if (typeof provided !== "string" || typeof expected !== "string" || !expected) {
    return false;
  }
  const a = Buffer.from(provided, "utf8");
  const b = Buffer.from(expected, "utf8");
  if (a.length !== b.length) {
    return false;
  }
  return crypto.timingSafeEqual(a, b);
}

export function resolveLanguageChoice(input) {
  if (typeof input !== "string") return null;
  const cleaned = input.trim();
  if (ALLOWED_LANGUAGE_CODES.has(cleaned)) return cleaned;
  const lower = cleaned.toLowerCase();
  if (SHORT_LANG_MAP[lower]) return SHORT_LANG_MAP[lower];
  const byLabel = LANGUAGES.find((l) => l.label.toLowerCase() === lower);
  return byLabel ? byLabel.code : null;
}

export function getLanguageLabel(code) {
  return LANGUAGES.find((l) => l.code === code)?.label || code;
}

export function buildLanguageKeyboard(currentCode) {
  const rows = [];
  for (let i = 0; i < LANGUAGES.length; i += 2) {
    rows.push(
      LANGUAGES.slice(i, i + 2).map((lang) => ({
        text: lang.code === currentCode ? `✓ ${lang.label}` : lang.label,
        callback_data: `lang:${lang.code}`,
      }))
    );
  }
  return { inline_keyboard: rows };
}

export function isHighScamRisk(assessment) {
  return (
    (assessment?.scamRiskProbability ?? 0) >= 0.5 ||
    (assessment?.asksForSecretsProbability ?? 0) >= 0.4
  );
}

export function buildResultActionKeyboard(result) {
  const rows = [];
  const hasDueDate = Boolean(result?.base?.dueDate && parseDueDate(result.base.dueDate));
  const hasReminder = Boolean(result?.base?.reminderDate);

  if (hasDueDate || hasReminder) {
    const row = [];
    if (hasReminder) row.push({ text: "⏰ Remind me", callback_data: "act:remind" });
    if (hasDueDate) row.push({ text: "📅 Calendar (.ics)", callback_data: "act:ics" });
    rows.push(row);
  }

  rows.push([
    { text: "✍️ Formal", callback_data: "tone:formal" },
    { text: "💬 WhatsApp", callback_data: "tone:whatsapp" },
    { text: "⚖️ Dispute", callback_data: "tone:dispute" },
  ]);

  const bottomRow = [{ text: "🌐 Switch language", callback_data: "act:lang_menu" }];
  if (isHighScamRisk(result?.assessment)) {
    bottomRow.unshift({ text: "🚨 Warn family", callback_data: "act:scam_card" });
  }
  rows.push(bottomRow);

  return { inline_keyboard: rows };
}

export function formatTelegramSummary(result) {
  const { base, localized, assessment } = result;
  const scamPct = Math.round(assessment.scamRiskProbability * 100);
  const otpPct = Math.round(assessment.asksForSecretsProbability * 100);
  const urgentPct = Math.round(assessment.urgentProbability * 100);

  const lines = [`📄 ${localized.title}`];
  const meta = [];
  if (base.amount) meta.push(`Amount: ${base.amount}`);
  if (base.dueDate) meta.push(`Due: ${base.dueDate}`);
  if (base.reminderDate) meta.push(`Reminder: ${base.reminderDate}`);
  if (meta.length) lines.push(meta.join(" · "));

  lines.push("");
  for (const bullet of localized.summary || []) {
    lines.push(`• ${bullet}`);
  }

  lines.push("");
  lines.push(
    `Risk check (${assessment.category.value.replaceAll("_", " ")}): Urgent ${urgentPct}% · Scam ${scamPct}% · OTP risk ${otpPct}%`
  );

  if (isHighScamRisk(assessment)) {
    lines.push(
      "⚠️ WARNING: High scam/OTP risk. Do NOT call unverified numbers, click links, pay, or share OTP/PIN/CVV. India cybercrime helpline: 1930"
    );
  }

  if (localized.replyDraft) {
    lines.push("");
    lines.push("✍️ Reply draft (review before sending):");
    lines.push(localized.replyDraft);
  }

  lines.push("");
  lines.push("🎙️ Tip: Send a voice note anytime to ask a question about this document!");

  return lines.join("\n").slice(0, 4000);
}

export class TelegramBotService {
  constructor({
    telegramConfig,
    maxUploadBytes,
    pipeline,
    sarvam,
    rateLimiter,
    reminderStore = null,
    reminderCheckIntervalMs = 60_000,
  }) {
    this.config = telegramConfig;
    this.maxUploadBytes = maxUploadBytes;
    this.pipeline = pipeline;
    this.sarvam = sarvam;
    this.rateLimiter = rateLimiter;
    this.reminderStore = reminderStore;
    this.reminderCheckIntervalMs = reminderCheckIntervalMs;
    this.chatLanguages = new Map();
    this.lastResults = new Map();
    this.pollingActive = false;
    this.pollingAbort = null;
    this.reminderTimer = null;
    this.reminderInFlight = false;
  }

  isEnabled() {
    return Boolean(this.config.botToken);
  }

  isChatAllowed(chatId) {
    if (!Number.isSafeInteger(chatId) && typeof chatId !== "string") return false;
    if (this.config.allowedChatIds.size === 0) return true;
    return this.config.allowedChatIds.has(String(chatId));
  }

  getChatLanguage(chatId) {
    if (this.reminderStore) {
      const saved = this.reminderStore.getLanguage(chatId);
      if (saved && ALLOWED_LANGUAGE_CODES.has(saved)) return saved;
    }
    return this.chatLanguages.get(String(chatId)) || this.config.defaultLanguage;
  }

  setChatLanguage(chatId, langCode) {
    if (this.reminderStore) {
      this.reminderStore.setLanguage(chatId, langCode);
    }
    if (this.chatLanguages.size > 10_000) {
      const oldest = this.chatLanguages.keys().next().value;
      if (oldest) this.chatLanguages.delete(oldest);
    }
    this.chatLanguages.set(String(chatId), langCode);
  }

  pruneLastResults(now = Date.now()) {
    for (const [key, entry] of this.lastResults.entries()) {
      if (now - entry.storedAt > LAST_RESULT_TTL_MS) {
        this.lastResults.delete(key);
      }
    }
  }

  saveLastResult(chatId, result, now = Date.now()) {
    this.pruneLastResults(now);
    if (this.lastResults.size >= 1000) {
      const oldest = this.lastResults.keys().next().value;
      if (oldest) this.lastResults.delete(oldest);
    }
    this.lastResults.set(String(chatId), { result, storedAt: now });
  }

  getLastResult(chatId, now = Date.now()) {
    const entry = this.lastResults.get(String(chatId));
    if (!entry) return null;
    if (now - entry.storedAt > LAST_RESULT_TTL_MS) {
      this.lastResults.delete(String(chatId));
      return null;
    }
    return entry.result;
  }

  redact(err) {
    const raw = err instanceof Error ? err.message : "Telegram API error";
    return this.config.botToken ? raw.replaceAll(this.config.botToken, "[REDACTED]") : raw;
  }

  apiUrl(method) {
    return `${this.config.apiBaseUrl}/bot${this.config.botToken}/${method}`;
  }

  fileUrl(filePath) {
    return `${this.config.apiBaseUrl}/file/bot${this.config.botToken}/${filePath}`;
  }

  async callApi(method, body, timeoutMs = 15_000) {
    const res = await fetch(this.apiUrl(method), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!res.ok) {
      throw new Error(`${method} failed with HTTP ${res.status}`);
    }
    return res.json();
  }

  async sendMessage(chatId, text, replyMarkup = undefined) {
    const body = {
      chat_id: chatId,
      text: String(text).slice(0, 4000),
      disable_web_page_preview: true,
    };
    if (replyMarkup) body.reply_markup = replyMarkup;
    await this.callApi("sendMessage", body);
  }

  async sendLanguageMenu(chatId, prefix = "Choose your language:") {
    const current = this.getChatLanguage(chatId);
    await this.sendMessage(
      chatId,
      `${prefix}\nCurrent: ${getLanguageLabel(current)} (${current})`,
      buildLanguageKeyboard(current)
    );
  }

  async sendAudio(chatId, audioBuffer, title) {
    const form = new FormData();
    form.append("chat_id", String(chatId));
    form.append("title", String(title || "Kaagaz explanation").slice(0, 64));
    form.append("audio", new Blob([audioBuffer], { type: "audio/mpeg" }), "kaagaz-explanation.mp3");

    const res = await fetch(this.apiUrl("sendAudio"), {
      method: "POST",
      body: form,
      signal: AbortSignal.timeout(25_000),
    });
    if (!res.ok) {
      throw new Error(`sendAudio failed with HTTP ${res.status}`);
    }
  }

  async sendDocumentBuffer(chatId, buffer, filename, mimeType, caption = "") {
    const form = new FormData();
    form.append("chat_id", String(chatId));
    if (caption) form.append("caption", caption.slice(0, 1000));
    form.append("document", new Blob([buffer], { type: mimeType }), filename);

    const res = await fetch(this.apiUrl("sendDocument"), {
      method: "POST",
      body: form,
      signal: AbortSignal.timeout(25_000),
    });
    if (!res.ok) {
      throw new Error(`sendDocument failed with HTTP ${res.status}`);
    }
  }

  async sendChatAction(chatId, action = "typing") {
    await this.callApi("sendChatAction", { chat_id: chatId, action }, 5_000).catch(() => {});
  }

  async sendResultWithAudio(chatId, result, targetLanguage) {
    await this.sendMessage(chatId, formatTelegramSummary(result), buildResultActionKeyboard(result));
    const spoken = result.localized.spokenSummary;
    if (spoken) {
      await this.sendChatAction(chatId, "upload_audio");
      const audio = await this.sarvam.synthesizeSpeech({
        text: spoken,
        languageCode: targetLanguage,
      });
      await this.sendAudio(chatId, audio, result.localized.title);
    }
  }

  async downloadRawTelegramFile(fileId, fallbackName) {
    if (typeof fileId !== "string" || fileId.length === 0 || fileId.length > 256) {
      throw new Error("Invalid Telegram file ID.");
    }
    const meta = await this.callApi("getFile", { file_id: fileId });
    const filePath = meta?.result?.file_path;
    const fileSize = meta?.result?.file_size || 0;
    if (
      !meta?.ok ||
      typeof filePath !== "string" ||
      !SAFE_TG_FILE_PATH_RE.test(filePath) ||
      filePath.startsWith("/") ||
      filePath.includes("..") ||
      filePath.includes("//")
    ) {
      throw new Error("Invalid Telegram file metadata.");
    }
    if (fileSize > this.maxUploadBytes) {
      throw new Error(`File exceeds the ${Math.round(this.maxUploadBytes / (1024 * 1024))} MB limit.`);
    }

    const dlRes = await fetch(this.fileUrl(filePath), {
      signal: AbortSignal.timeout(25_000),
    });
    if (!dlRes.ok) {
      throw new Error(`File download failed with HTTP ${dlRes.status}`);
    }

    const contentLen = Number(dlRes.headers.get("content-length") || 0);
    if (contentLen > this.maxUploadBytes) {
      throw new Error("Downloaded file exceeds size limit.");
    }

    // Stream response with strict byte cap to prevent OOM on misreported content-length.
    const reader = dlRes.body?.getReader();
    if (!reader) {
      throw new Error("Empty Telegram file stream.");
    }
    const chunks = [];
    let received = 0;
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      received += value.byteLength;
      if (received > this.maxUploadBytes) {
        await reader.cancel().catch(() => {});
        throw new Error("Downloaded file exceeds size limit.");
      }
      chunks.push(Buffer.from(value));
    }
    const buffer = Buffer.concat(chunks, received);
    return {
      buffer,
      filename: fallbackName || filePath.split("/").pop() || "file",
      filePath,
    };
  }

  async downloadTelegramDocument(fileId, fallbackName) {
    const raw = await this.downloadRawTelegramFile(fileId, fallbackName);
    const validated = validateUploadedDocument({
      dataBase64: raw.buffer.toString("base64"),
      filename: raw.filename,
      maxBytes: this.maxUploadBytes,
    });
    if (!validated.ok) {
      throw new Error(validated.error);
    }
    return validated;
  }

  async sendRemindersList(chatId) {
    if (!this.reminderStore) {
      await this.sendMessage(chatId, "Reminders storage is not enabled.");
      return;
    }
    const pending = this.reminderStore.listPendingForChat(chatId);
    if (pending.length === 0) {
      await this.sendMessage(
        chatId,
        "No upcoming reminders saved. Send a bill with a due date and tap \"⏰ Remind me\"!"
      );
      return;
    }

    const lines = ["⏰ Your upcoming reminders:"];
    const buttons = [];
    for (const r of pending) {
      const amt = r.amount ? ` (${r.amount})` : "";
      lines.push(`• #${r.id} ${r.title}${amt} — Due ${r.due_date} (alert on ${r.remind_on})`);
      buttons.push([{ text: `🗑 Delete #${r.id} ${r.title.slice(0, 20)}`, callback_data: `delrem:${r.id}` }]);
    }
    await this.sendMessage(chatId, lines.join("\n"), { inline_keyboard: buttons });
  }

  async processDueReminders(now = new Date()) {
    if (!this.isEnabled() || !this.reminderStore || this.reminderInFlight) return;
    this.reminderInFlight = true;
    try {
      const dueList = this.reminderStore.getDueReminders(now);
      for (const rem of dueList) {
        // Atomic claim prevents duplicate alerts across overlapping ticks.
        if (!this.reminderStore.claimReminder(rem.id)) continue;
        try {
          const amt = rem.amount ? ` (${rem.amount})` : "";
          const baseText = `Reminder: Your "${rem.title}"${amt} is due on ${rem.due_date}. Please check and pay via the official portal only — never share OTP, PIN, or passwords.`;
          const localized =
            rem.language_code === "en-IN"
              ? baseText
              : await this.sarvam.translateText({
                  text: baseText,
                  sourceLanguage: "en-IN",
                  targetLanguage: rem.language_code,
                });

          await this.sendMessage(rem.chat_id, `⏰ ${localized}`);
          const audio = await this.sarvam.synthesizeSpeech({
            text: localized,
            languageCode: rem.language_code,
          });
          await this.sendAudio(rem.chat_id, audio, `Reminder: ${rem.title}`);
          this.reminderStore.markSent(rem.id);
        } catch (err) {
          this.reminderStore.releaseClaim(rem.id);
          console.error("Failed to send reminder:", this.redact(err));
        }
      }
    } finally {
      this.reminderInFlight = false;
    }
  }

  startReminderScheduler() {
    if (!this.isEnabled() || !this.reminderStore || this.reminderTimer) return;
    this.processDueReminders().catch(() => {});
    this.reminderTimer = setInterval(() => {
      this.processDueReminders().catch(() => {});
    }, this.reminderCheckIntervalMs);
    this.reminderTimer.unref();
    console.log("Reminder scheduler active (SQLite).");
  }

  stopReminderScheduler() {
    if (this.reminderTimer) {
      clearInterval(this.reminderTimer);
      this.reminderTimer = null;
    }
  }

  async handleCallbackQuery(callbackQuery) {
    const id = callbackQuery?.id;
    const data = typeof callbackQuery?.data === "string" ? callbackQuery.data : "";
    const chatId = callbackQuery?.message?.chat?.id;
    const messageId = callbackQuery?.message?.message_id;
    if (!id || chatId === undefined) return;
    if (!this.isChatAllowed(chatId)) return;

    const ack = (text) =>
      this.callApi("answerCallbackQuery", text ? { callback_query_id: id, text } : { callback_query_id: id }).catch(
        () => {}
      );

    if (data === "act:lang_menu") {
      await ack();
      await this.sendLanguageMenu(chatId);
      return;
    }

    if (data.startsWith("lang:")) {
      const resolved = resolveLanguageChoice(data.slice(5));
      if (!resolved) {
        await ack("Unsupported language.");
        return;
      }

      this.setChatLanguage(chatId, resolved);
      const label = getLanguageLabel(resolved);
      await ack(`Language set to ${label} ✓`);

      if (messageId) {
        await this.callApi("editMessageText", {
          chat_id: chatId,
          message_id: messageId,
          text: `Language updated to ${label} (${resolved}) ✓`,
          reply_markup: buildLanguageKeyboard(resolved),
        }).catch(() => {});
      }

      const last = this.getLastResult(chatId);
      if (last) {
        const limit = this.rateLimiter.check(`tg:${chatId}`);
        if (!limit.allowed) return;
        try {
          await this.sendChatAction(chatId, "typing");
          const localized = await this.pipeline.translateBundle({
            title: last.base.title,
            summary: last.base.summary,
            replyDraft: last.base.replyDraft,
            spokenSummary: last.base.spokenSummary,
            targetLanguage: resolved,
          });
          const updated = { ...last, localized };
          this.saveLastResult(chatId, updated);
          await this.sendResultWithAudio(chatId, updated, resolved);
        } catch (err) {
          console.error("Telegram re-translate error:", this.redact(err));
        }
      }
      return;
    }

    if (data.startsWith("delrem:")) {
      const rawId = data.slice(7);
      const remId = DIGITS_ONLY_RE.test(rawId) ? Number.parseInt(rawId, 10) : NaN;
      if (this.reminderStore && Number.isSafeInteger(remId) && remId > 0) {
        const deleted = this.reminderStore.deleteReminder(chatId, remId);
        await ack(deleted ? "Reminder deleted ✓" : "Reminder not found.");
        if (deleted) await this.sendRemindersList(chatId);
      } else {
        await ack("Invalid reminder ID.");
      }
      return;
    }

    const last = this.getLastResult(chatId);
    if (!last) {
      await ack("Send a bill or notice first!");
      return;
    }

    if (data === "act:ics") {
      try {
        const icsBuffer = generateBillReminderIcs({
          title: last.base.title,
          amount: last.base.amount,
          dueDate: last.base.dueDate,
          summary: last.base.summary,
        });
        await ack("Sending calendar file…");
        await this.sendDocumentBuffer(
          chatId,
          icsBuffer,
          "kaagaz-reminder.ics",
          "text/calendar; charset=utf-8",
          `📅 Tap to add "${last.base.title}" (due ${last.base.dueDate}) to your calendar.`
        );
      } catch (err) {
        await ack("No valid due date found.");
      }
      return;
    }

    if (data === "act:remind") {
      if (!this.reminderStore || !last.base.reminderDate || !last.base.dueDate) {
        await ack("No upcoming due date found.");
        return;
      }
      const targetLanguage = this.getChatLanguage(chatId);
      let saved;
      try {
        saved = this.reminderStore.addReminder({
          chatId,
          title: last.base.title,
          amount: last.base.amount,
          dueDate: last.base.dueDate,
          remindOn: last.base.reminderDate,
          languageCode: targetLanguage,
        });
      } catch (err) {
        await ack(err instanceof Error ? err.message : "Could not save reminder.");
        return;
      }
      await ack(saved.duplicate ? "Already saved!" : `Reminder set for ${last.base.reminderDate} ✓`);
      await this.sendMessage(
        chatId,
        saved.duplicate
          ? `⏰ Reminder is already set for ${last.base.reminderDate} (${last.base.title}). Use /reminders to view.`
          : `⏰ Reminder saved! I'll send a text + voice alert on ${last.base.reminderDate} for "${last.base.title}" (due ${last.base.dueDate}).\nUse /reminders anytime to view or delete.`
      );
      return;
    }

    if (data.startsWith("tone:")) {
      const tone = data.slice(5);
      if (!ALLOWED_TONES.has(tone)) {
        await ack("Unsupported reply tone.");
        return;
      }
      const limit = this.rateLimiter.check(`tg:${chatId}`);
      if (!limit.allowed) {
        await ack(`Wait ${limit.retryAfterSec}s.`);
        return;
      }
      await ack(`Drafting ${tone} reply…`);
      try {
        await this.sendChatAction(chatId, "typing");
        const targetLanguage = this.getChatLanguage(chatId);
        const rewritten = await this.sarvam.rewriteReplyDraft({
          documentText: last.extractedText,
          tone,
        });
        const finalDraft =
          targetLanguage === "en-IN"
            ? rewritten.draft
            : await this.sarvam.translateText({
                text: rewritten.draft,
                sourceLanguage: "en-IN",
                targetLanguage,
              });
        await this.sendMessage(
          chatId,
          `✍️ ${rewritten.tone.toUpperCase()} reply draft (review before sending):\n\n${finalDraft}`
        );
      } catch (err) {
        console.error("Tone rewrite error:", this.redact(err));
        await this.sendMessage(chatId, "Could not rewrite reply draft right now.").catch(() => {});
      }
      return;
    }

    if (data === "act:scam_card") {
      await ack("Preparing family warning…");
      try {
        await this.sendChatAction(chatId, "typing");
        const targetLanguage = this.getChatLanguage(chatId);
        const scamPct = Math.round(last.assessment.scamRiskProbability * 100);
        const otpPct = Math.round(last.assessment.asksForSecretsProbability * 100);
        const baseCard = [
          `SCAM WARNING — Please be careful and share with family.`,
          `A suspicious message ("${last.base.title}") was detected with ${scamPct}% scam risk and ${otpPct}% OTP/credential risk.`,
          `Do NOT call unknown phone numbers, click suspicious links, pay small "verification" fees, or share OTP, PIN, CVV, or bank passwords.`,
          `If money or data is compromised in India, call the official Cybercrime Helpline 1930 or visit https://cybercrime.gov.in.`,
        ].join("\n\n");

        const localizedCard =
          targetLanguage === "en-IN"
            ? baseCard
            : await this.sarvam.translateText({
                text: baseCard,
                sourceLanguage: "en-IN",
                targetLanguage,
              });

        await this.sendMessage(chatId, `🚨 ${localizedCard}`);
        const audio = await this.sarvam.synthesizeSpeech({
          text: localizedCard,
          languageCode: targetLanguage,
        });
        await this.sendAudio(chatId, audio, "Scam Warning — Share with Family");
      } catch (err) {
        console.error("Scam card error:", this.redact(err));
      }
      return;
    }

    await ack();
  }

  async handleVoiceQuestion(chatId, fileId, fallbackName) {
    const last = this.getLastResult(chatId);
    if (!last) {
      await this.sendMessage(
        chatId,
        "First send a bill, bank letter, or notice (photo, PDF, or text) — then send a voice note to ask questions about it!"
      );
      return;
    }

    const limit = this.rateLimiter.check(`tg:${chatId}`);
    if (!limit.allowed) {
      await this.sendMessage(chatId, `Too many requests. Please wait ${limit.retryAfterSec}s.`);
      return;
    }

    const targetLanguage = this.getChatLanguage(chatId);
    try {
      await this.sendChatAction(chatId, "typing");
      const rawAudio = await this.downloadRawTelegramFile(fileId, fallbackName);
      const extMatch = (rawAudio.filename || "").toLowerCase().match(/\.[a-z0-9]+$/);
      const ext = extMatch && ALLOWED_AUDIO_EXTS.has(extMatch[0]) ? extMatch[0] : ".ogg";
      const mimeType = ALLOWED_AUDIO_EXTS.get(ext) || "audio/ogg";

      // Stage 1: Saaras v4 STT (auto-detects spoken Indian language)
      const stt = await this.sarvam.transcribeAudio({
        buffer: rawAudio.buffer,
        filename: `voice${ext}`,
        mimeType,
        languageCode: "unknown",
      });

      // Stage 2: Grounded answer from Sarvam 105B
      const answerEn = await this.sarvam.answerDocumentQuestion({
        documentText: last.extractedText,
        question: stt.transcript,
      });

      // Stage 3: Translate answer to user's selected language
      const localizedAnswer =
        targetLanguage === "en-IN"
          ? answerEn
          : await this.sarvam.translateText({
              text: answerEn,
              sourceLanguage: "en-IN",
              targetLanguage,
            });

      await this.sendMessage(chatId, `🎙️ "${stt.transcript}"\n\n${localizedAnswer}`);

      // Stage 4: Spoken voice reply via Bulbul v4 Flash
      await this.sendChatAction(chatId, "upload_audio");
      const replyAudio = await this.sarvam.synthesizeSpeech({
        text: localizedAnswer,
        languageCode: targetLanguage,
      });
      await this.sendAudio(chatId, replyAudio, `Answer: ${last.localized.title}`);
    } catch (err) {
      console.error("Telegram voice Q&A error:", this.redact(err));
      await this.sendMessage(
        chatId,
        "Sorry, I could not process that voice note. Please try speaking clearly in a shorter clip."
      ).catch(() => {});
    }
  }

  async handleUpdate(update) {
    if (update?.callback_query) {
      await this.handleCallbackQuery(update.callback_query);
      return;
    }

    const msg = update?.message || update?.edited_message;
    const chatId = msg?.chat?.id;
    if (!msg || chatId === undefined) return;
    if (!this.isChatAllowed(chatId)) return;

    const text = typeof msg.text === "string" ? msg.text.trim() : "";

    if (text.startsWith("/start") || text.startsWith("/help")) {
      const current = this.getChatLanguage(chatId);
      await this.sendMessage(
        chatId,
        [
          "Namaste! Main Kaagaz hoon.",
          "1. Bill, bank letter ya notice ki photo/PDF bhejo (ya text paste karo).",
          "2. Scam check, simple summary, reply draft, .ics calendar aur voice audio pao.",
          "3. Voice note bhejkar koi bhi sawal puchho (Saaras + Bulbul)!",
          "4. /reminders se apne saved reminders dekho.",
          "",
          `Current language: ${getLanguageLabel(current)} (${current})`,
          "Tap a button below to switch language anytime:",
          "",
          "Security promise: OTP, PIN, CVV ya bank password kabhi share mat karna.",
        ].join("\n"),
        buildLanguageKeyboard(current)
      );
      return;
    }

    if (text.startsWith("/reminders")) {
      await this.sendRemindersList(chatId);
      return;
    }

    if (text.startsWith("/lang")) {
      const arg = text.split(/\s+/)[1];
      if (!arg) {
        await this.sendLanguageMenu(chatId);
        return;
      }
      const resolved = resolveLanguageChoice(arg);
      if (!resolved) {
        await this.sendLanguageMenu(chatId, `Unknown language "${arg}". Tap a button below:`);
        return;
      }
      this.setChatLanguage(chatId, resolved);
      await this.sendMessage(
        chatId,
        `Language updated to ${getLanguageLabel(resolved)} (${resolved}) ✓\nNow send a photo, PDF, or text.`
      );
      return;
    }

    // Handle Telegram voice note / audio follow-up Q&A (Saaras v4 -> 105B -> Mayura -> Bulbul)
    if (msg.voice?.file_id) {
      await this.handleVoiceQuestion(chatId, msg.voice.file_id, "voice.ogg");
      return;
    }
    if (msg.audio?.file_id) {
      await this.handleVoiceQuestion(chatId, msg.audio.file_id, msg.audio.file_name || "audio.mp3");
      return;
    }

    const hasPhoto = Array.isArray(msg.photo) && msg.photo.length > 0;
    const hasDoc = Boolean(msg.document?.file_id);
    if (!hasPhoto && !hasDoc && text && text.length <= 16) {
      const bareLang = resolveLanguageChoice(text);
      if (bareLang) {
        this.setChatLanguage(chatId, bareLang);
        await this.sendMessage(
          chatId,
          `Language updated to ${getLanguageLabel(bareLang)} (${bareLang}) ✓\nNow send a photo, PDF, or text.`
        );
        return;
      }
    }

    if (!hasPhoto && !hasDoc && !text) {
      await this.sendMessage(chatId, "Bill, letter ya notice ki photo/PDF bhejo, text paste karo, ya voice note se sawal puchho.");
      return;
    }

    const limit = this.rateLimiter.check(`tg:${chatId}`);
    if (!limit.allowed) {
      await this.sendMessage(chatId, `Too many requests. Please wait ${limit.retryAfterSec}s and try again.`);
      return;
    }

    const targetLanguage = this.getChatLanguage(chatId);
    try {
      await this.sendChatAction(chatId, "typing");

      let validatedFile = null;
      if (hasDoc) {
        validatedFile = await this.downloadTelegramDocument(msg.document.file_id, msg.document.file_name);
      } else if (hasPhoto) {
        const largest = msg.photo[msg.photo.length - 1];
        validatedFile = await this.downloadTelegramDocument(largest.file_id, "photo.jpg");
      }

      const result = await this.pipeline.analyze({
        file: validatedFile,
        text: validatedFile ? null : text,
        targetLanguage,
        ocrLanguage: targetLanguage === "en-IN" ? "en-IN" : "indic",
      });

      this.saveLastResult(chatId, result);
      await this.sendResultWithAudio(chatId, result, targetLanguage);
    } catch (err) {
      console.error("Telegram pipeline error:", this.redact(err));
      await this.sendMessage(
        chatId,
        "Sorry, I could not process that right now. Please send a clear PDF/PNG/JPG photo or plain text (never share OTP/PIN)."
      ).catch(() => {});
    }
  }

  startPolling() {
    if (!this.isEnabled() || !this.config.polling || this.pollingActive) return;
    this.pollingActive = true;
    this.pollingAbort = new AbortController();
    let offset = 0;

    console.log("Telegram bot long-polling started.");

    const loop = async () => {
      while (this.pollingActive) {
        try {
          const res = await fetch(this.apiUrl("getUpdates"), {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              offset,
              timeout: 25,
              allowed_updates: ["message", "edited_message", "callback_query"],
            }),
            signal: this.pollingAbort.signal,
          });
          if (!res.ok) {
            throw new Error(`getUpdates HTTP ${res.status}`);
          }
          const data = await res.json();
          const updates = Array.isArray(data?.result) ? data.result : [];
          for (const update of updates) {
            if (typeof update.update_id === "number") {
              offset = Math.max(offset, update.update_id + 1);
            }
            this.handleUpdate(update).catch((err) => {
              console.error("Telegram update error:", this.redact(err));
            });
          }
        } catch (err) {
          if (!this.pollingActive) break;
          console.error("Telegram polling error:", this.redact(err));
          await new Promise((r) => setTimeout(r, 3000));
        }
      }
    };

    loop();
  }

  stopPolling() {
    this.pollingActive = false;
    this.pollingAbort?.abort();
  }
}
