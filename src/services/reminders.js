import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { formatIsoDate } from "../utils/dates.js";

const MAX_PENDING_PER_CHAT = 25;

// sent states: 0 = pending, 1 = sent, 2 = sending (claimed atomically)
export class ReminderStore {
  constructor(dbPath = "data/kaagaz.db") {
    this.dbPath = dbPath;
    if (dbPath !== ":memory:") {
      fs.mkdirSync(path.dirname(path.resolve(dbPath)), { recursive: true });
    }
    this.db = new DatabaseSync(dbPath);
    this.init();
  }

  init() {
    this.db.exec(`
      PRAGMA journal_mode = WAL;
      CREATE TABLE IF NOT EXISTS chat_preferences (
        chat_id TEXT PRIMARY KEY,
        language_code TEXT NOT NULL,
        voice_id TEXT,
        phone_number TEXT,
        updated_at TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS reminders (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        chat_id TEXT NOT NULL,
        title TEXT NOT NULL,
        amount TEXT,
        due_date TEXT NOT NULL,
        remind_on TEXT NOT NULL,
        language_code TEXT NOT NULL,
        sent INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_reminders_due ON reminders (sent, remind_on);
    `);
    // Recover any reminders stuck in 'sending' state after an abrupt crash.
    this.db.prepare("UPDATE reminders SET sent = 0 WHERE sent = 2").run();
    // Safe additive schema migrations for existing databases.
    const cols = this.db.prepare("PRAGMA table_info(chat_preferences)").all().map((r) => r.name);
    if (!cols.includes("voice_id")) {
      this.db.exec("ALTER TABLE chat_preferences ADD COLUMN voice_id TEXT");
    }
    if (!cols.includes("phone_number")) {
      this.db.exec("ALTER TABLE chat_preferences ADD COLUMN phone_number TEXT");
    }
  }

  getLanguage(chatId) {
    const row = this.db
      .prepare("SELECT language_code FROM chat_preferences WHERE chat_id = ?")
      .get(String(chatId));
    return row?.language_code || null;
  }

  setLanguage(chatId, languageCode) {
    this.db
      .prepare(
        `INSERT INTO chat_preferences (chat_id, language_code, updated_at)
         VALUES (?, ?, ?)
         ON CONFLICT(chat_id) DO UPDATE SET language_code = excluded.language_code, updated_at = excluded.updated_at`
      )
      .run(String(chatId), String(languageCode).slice(0, 16), new Date().toISOString());
  }

  getVoiceId(chatId) {
    const row = this.db
      .prepare("SELECT voice_id FROM chat_preferences WHERE chat_id = ?")
      .get(String(chatId));
    return row?.voice_id || null;
  }

  setVoiceId(chatId, voiceId, fallbackLang = "hi-IN") {
    this.db
      .prepare(
        `INSERT INTO chat_preferences (chat_id, language_code, voice_id, updated_at)
         VALUES (?, ?, ?, ?)
         ON CONFLICT(chat_id) DO UPDATE SET voice_id = excluded.voice_id, updated_at = excluded.updated_at`
      )
      .run(
        String(chatId),
        String(fallbackLang).slice(0, 16),
        voiceId ? String(voiceId).slice(0, 128) : null,
        new Date().toISOString()
      );
  }

  getPhoneNumber(chatId) {
    const row = this.db
      .prepare("SELECT phone_number FROM chat_preferences WHERE chat_id = ?")
      .get(String(chatId));
    return row?.phone_number || null;
  }

  setPhoneNumber(chatId, phoneNumber, fallbackLang = "hi-IN") {
    this.db
      .prepare(
        `INSERT INTO chat_preferences (chat_id, language_code, phone_number, updated_at)
         VALUES (?, ?, ?, ?)
         ON CONFLICT(chat_id) DO UPDATE SET phone_number = excluded.phone_number, updated_at = excluded.updated_at`
      )
      .run(
        String(chatId),
        String(fallbackLang).slice(0, 16),
        phoneNumber ? String(phoneNumber).slice(0, 20) : null,
        new Date().toISOString()
      );
  }

  addReminder({ chatId, title, amount = null, dueDate, remindOn, languageCode }) {
    const cid = String(chatId);
    const safeTitle = String(title).slice(0, 120);
    const safeDue = String(dueDate).slice(0, 40);

    const existing = this.db
      .prepare(
        `SELECT id FROM reminders WHERE chat_id = ? AND title = ? AND due_date = ? AND sent IN (0, 2)`
      )
      .get(cid, safeTitle, safeDue);
    if (existing) {
      return { id: existing.id, duplicate: true };
    }

    const countRow = this.db
      .prepare("SELECT COUNT(*) AS cnt FROM reminders WHERE chat_id = ? AND sent IN (0, 2)")
      .get(cid);
    if ((countRow?.cnt ?? 0) >= MAX_PENDING_PER_CHAT) {
      throw new Error(`Maximum ${MAX_PENDING_PER_CHAT} active reminders per chat reached.`);
    }

    const res = this.db
      .prepare(
        `INSERT INTO reminders (chat_id, title, amount, due_date, remind_on, language_code, sent, created_at)
         VALUES (?, ?, ?, ?, ?, ?, 0, ?)`
      )
      .run(
        cid,
        safeTitle,
        amount ? String(amount).slice(0, 60) : null,
        safeDue,
        String(remindOn).slice(0, 20),
        String(languageCode).slice(0, 16),
        new Date().toISOString()
      );
    return { id: Number(res.lastInsertRowid), duplicate: false };
  }

  listPendingForChat(chatId) {
    return this.db
      .prepare(
        `SELECT id, title, amount, due_date, remind_on, language_code
         FROM reminders
         WHERE chat_id = ? AND sent = 0
         ORDER BY remind_on ASC
         LIMIT 25`
      )
      .all(String(chatId));
  }

  deleteReminder(chatId, id) {
    if (!Number.isSafeInteger(id) || id <= 0) return false;
    const res = this.db
      .prepare("DELETE FROM reminders WHERE id = ? AND chat_id = ?")
      .run(id, String(chatId));
    return res.changes > 0;
  }

  getDueReminders(today = new Date()) {
    const todayIso = formatIsoDate(today);
    return this.db
      .prepare(
        `SELECT id, chat_id, title, amount, due_date, remind_on, language_code
         FROM reminders
         WHERE sent = 0 AND remind_on <= ?
         ORDER BY remind_on ASC
         LIMIT 50`
      )
      .all(todayIso);
  }

  claimReminder(id) {
    if (!Number.isSafeInteger(id) || id <= 0) return false;
    const res = this.db.prepare("UPDATE reminders SET sent = 2 WHERE id = ? AND sent = 0").run(id);
    return res.changes === 1;
  }

  releaseClaim(id) {
    if (!Number.isSafeInteger(id) || id <= 0) return;
    this.db.prepare("UPDATE reminders SET sent = 0 WHERE id = ? AND sent = 2").run(id);
  }

  markSent(id) {
    if (!Number.isSafeInteger(id) || id <= 0) return;
    this.db.prepare("UPDATE reminders SET sent = 1 WHERE id = ?").run(id);
  }

  close() {
    this.db.close();
  }
}
