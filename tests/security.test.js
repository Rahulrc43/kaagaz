import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import path from "node:path";
import {
  EncryptedSessionStore,
  decryptAesGcm,
  encryptAesGcm,
  fromBase64Url,
  toBase64Url,
} from "../src/security/crypto.js";
import { validateUploadedAudio, validateUploadedDocument, sanitizeFilename } from "../src/security/fileValidation.js";
import { RateLimiter } from "../src/security/rateLimit.js";
import { resolveSafePublicPath } from "../src/router.js";
import {
  SarvamService,
  extractDocAiText,
  extractJsonObject,
  splitIntoChunks,
  validateStructuredSummary,
} from "../src/services/sarvam.js";
import { computeReminderDate, parseDueDate } from "../src/utils/dates.js";
import { loadConfig } from "../src/config.js";
import {
  buildLanguageKeyboard,
  buildResultActionKeyboard,
  formatTelegramSummary,
  isHighScamRisk,
  resolveLanguageChoice,
  verifyWebhookSecret,
} from "../src/services/telegram.js";
import { ReminderStore } from "../src/services/reminders.js";
import { generateBillReminderIcs } from "../src/utils/calendar.js";
import { VoiceAgentService, isValidE164Phone } from "../src/services/voiceAgent.js";

function deriveClientKeys(serverPubB64u, saltB64u, clientEcdh) {
  const shared = clientEcdh.computeSecret(fromBase64Url(serverPubB64u));
  const salt = fromBase64Url(saltB64u);
  const c2s = Buffer.from(crypto.hkdfSync("sha256", shared, salt, Buffer.from("kaagaz:c2s:v1"), 32));
  const s2c = Buffer.from(crypto.hkdfSync("sha256", shared, salt, Buffer.from("kaagaz:s2c:v1"), 32));
  return { c2s, s2c };
}

test("ECDH P-256 + HKDF + AES-256-GCM round-trip and cross-endpoint AAD isolation", () => {
  const store = new EncryptedSessionStore({ ttlMs: 60_000, maxSessions: 10, replayWindowMs: 30_000 });
  const clientEcdh = crypto.createECDH("prime256v1");
  clientEcdh.generateKeys();

  const handshake = store.createSession(toBase64Url(clientEcdh.getPublicKey(null, "uncompressed")));
  const { c2s, s2c } = deriveClientKeys(handshake.serverPublicKey, handshake.salt, clientEcdh);

  const reqPayload = {
    text: "नमस्ते",
    language_code: "hi-IN",
    ts: Date.now(),
    nonce: toBase64Url(crypto.randomBytes(16)),
  };
  const ttsEnv = {
    sessionId: handshake.sessionId,
    ...encryptAesGcm(c2s, Buffer.from(JSON.stringify(reqPayload), "utf8"), `${handshake.sessionId}|tts-req|v1`),
  };

  // Cross-endpoint replay must fail AAD authentication.
  const wrongEndpoint = store.openRequest(ttsEnv, "analyze");
  assert.equal(wrongEndpoint.ok, false);
  assert.equal(wrongEndpoint.status, 400);

  // Matching endpoint succeeds.
  const opened = store.openRequest(ttsEnv, "tts");
  assert.equal(opened.ok, true);
  assert.equal(opened.payload.text, "नमस्ते");

  const fakeMp3 = Buffer.from([0xff, 0xf3, 0xc4, 0xc4, 0x01, 0x02]);
  const sealed = store.sealResponse(handshake.sessionId, fakeMp3, "tts");
  const decrypted = decryptAesGcm(s2c, sealed, `${handshake.sessionId}|tts-res|v1`);
  assert.deepEqual(decrypted, fakeMp3);
});

test("Replay attack and tampered ciphertext are rejected", () => {
  const store = new EncryptedSessionStore({ ttlMs: 60_000, maxSessions: 10, replayWindowMs: 30_000 });
  const clientEcdh = crypto.createECDH("prime256v1");
  clientEcdh.generateKeys();
  const handshake = store.createSession(toBase64Url(clientEcdh.getPublicKey(null, "uncompressed")));
  const { c2s } = deriveClientKeys(handshake.serverPublicKey, handshake.salt, clientEcdh);

  const payload = {
    text: "Hello",
    language_code: "en-IN",
    ts: Date.now(),
    nonce: toBase64Url(crypto.randomBytes(16)),
  };
  const env = {
    sessionId: handshake.sessionId,
    ...encryptAesGcm(c2s, Buffer.from(JSON.stringify(payload)), `${handshake.sessionId}|analyze-req|v1`),
  };

  assert.equal(store.openRequest(env, "analyze").ok, true);
  const replay = store.openRequest(env, "analyze");
  assert.equal(replay.ok, false);
  assert.equal(replay.status, 409);

  const ctBuf = fromBase64Url(env.ciphertext);
  ctBuf[0] ^= 0xff;
  const tampered = store.openRequest({ ...env, ciphertext: toBase64Url(ctBuf) }, "analyze");
  assert.equal(tampered.ok, false);
  assert.equal(tampered.status, 400);
});

test("Magic-byte file validation accepts real PDF/PNG/JPEG/TIFF and blocks spoofed files", () => {
  const pdf = Buffer.from("%PDF-1.7\n1 0 obj\n");
  assert.equal(validateUploadedDocument({ dataBase64: pdf.toString("base64url"), filename: "bill.pdf", maxBytes: 1024 }).ok, true);

  const png = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00]);
  const pngRes = validateUploadedDocument({ dataBase64: png.toString("base64url"), filename: "../../evil.png", maxBytes: 1024 });
  assert.equal(pngRes.ok, true);
  assert.equal(pngRes.mimeType, "image/png");
  assert.equal(pngRes.filename, "evil.png");

  const jpg = Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10]);
  assert.equal(validateUploadedDocument({ dataBase64: jpg.toString("base64url"), filename: "photo.jpg", maxBytes: 1024 }).mimeType, "image/jpeg");

  const tiff = Buffer.from([0x49, 0x49, 0x2a, 0x00, 0x08]);
  assert.equal(validateUploadedDocument({ dataBase64: tiff.toString("base64url"), filename: "scan.tiff", maxBytes: 1024 }).mimeType, "image/tiff");

  // Spoofed HTML pretending to be a PNG must be rejected.
  const fakeHtml = Buffer.from("<script>alert(1)</script>");
  assert.equal(validateUploadedDocument({ dataBase64: fakeHtml.toString("base64url"), filename: "fake.png", maxBytes: 1024 }).ok, false);

  // Oversized file must be rejected.
  assert.equal(validateUploadedDocument({ dataBase64: pdf.toString("base64url"), filename: "big.pdf", maxBytes: 5 }).ok, false);

  assert.equal(sanitizeFilename("C:\\Users\\x\\..\\doc.pdf", ".pdf"), "doc.pdf");
});

test("Due date parsing and reminder calculation match business rules", () => {
  const today = new Date("2026-12-24T00:00:00Z");
  assert.equal(computeReminderDate("2026-12-28", today), "2026-12-27");
  assert.equal(computeReminderDate("28 Dec 2026", today), "2026-12-27");
  assert.equal(computeReminderDate("24/12/2026", today), "2026-12-24");
  assert.equal(computeReminderDate("2026-12-20", today), null);
  assert.equal(parseDueDate("not-a-date"), null);
});

test("LLM JSON extraction, schema validation, chunking, and Doc AI block extraction", () => {
  const fenced = '```json\n{"title":"Electricity Bill","amount":"₹1,240","due_date":"2026-12-28","summary":["Bill","Pay","Soon"],"reply_draft":"Paid","spoken_summary":"Pay soon"}\n```';
  const obj = extractJsonObject(fenced);
  const valid = validateStructuredSummary(obj, new Date("2026-12-24T00:00:00Z"));
  assert.equal(valid.title, "Electricity Bill");
  assert.equal(valid.reminderDate, "2026-12-27");
  assert.equal(valid.summary.length, 3);

  assert.throws(() => validateStructuredSummary({ title: "x", summary: [] }));

  const chunks = splitIntoChunks("Word ".repeat(400), 100);
  assert.ok(chunks.length > 5);
  assert.ok(chunks.every((c) => c.length <= 100));

  const docText = extractDocAiText({
    documents: [{ pages: [{ blocks: [{ text: "Line 1" }, { text: "Line 2" }] }] }],
  });
  assert.equal(docText, "Line 1\nLine 2");
});

test("Path traversal and dotfiles are blocked", () => {
  const publicDir = path.resolve("public");
  assert.equal(resolveSafePublicPath(publicDir, "/../.env"), null);
  assert.equal(resolveSafePublicPath(publicDir, "/%2e%2e/.env"), null);
  assert.equal(resolveSafePublicPath(publicDir, "/.env"), null);
  assert.equal(resolveSafePublicPath(publicDir, "/..\\src\\config.js"), null);
  assert.equal(resolveSafePublicPath(publicDir, "/app.js"), path.resolve(publicDir, "app.js"));
});

test("Rate limiter, config, and SarvamService validation enforce boundaries", () => {
  const limiter = new RateLimiter({ maxRequests: 2, windowMs: 1000 });
  assert.equal(limiter.check("ip1", 100).allowed, true);
  assert.equal(limiter.check("ip1", 200).allowed, true);
  assert.equal(limiter.check("ip1", 300).allowed, false);
  assert.equal(limiter.check("ip1", 1200).allowed, true);

  assert.throws(() => loadConfig({}));
  assert.throws(() => loadConfig({ SARVAM_API_KEY: "test", TLS_CERT_PATH: "cert.pem" }));

  const svc = new SarvamService({
    apiKey: "test-key",
    ttsModel: "bulbul:v4-flash",
    ttsSpeaker: "shubh_enhi_ads",
    ttsSampleRate: 24000,
    ttsPace: 1,
    maxTextLength: 100,
    maxDocumentTextLength: 500,
  });
  assert.equal(svc.validateTtsInput({ text: "hi", language_code: "xx-YY" }).ok, false);
  assert.equal(svc.validateDocumentText("bad\x00text").ok, false);
  assert.equal(svc.validateDocumentText("Valid bill text").ok, true);
});

test("Telegram webhook secret check is constant-time safe and language/summary helpers work", () => {
  assert.equal(verifyWebhookSecret("my-secret-123", "my-secret-123"), true);
  assert.equal(verifyWebhookSecret("my-secret-124", "my-secret-123"), false);
  assert.equal(verifyWebhookSecret("short", "my-secret-123"), false);
  assert.equal(verifyWebhookSecret("", ""), false);
  assert.equal(verifyWebhookSecret(undefined, "abc"), false);

  assert.equal(resolveLanguageChoice("hi"), "hi-IN");
  assert.equal(resolveLanguageChoice("Kannada"), "kn-IN");
  assert.equal(resolveLanguageChoice("te-IN"), "te-IN");
  assert.equal(resolveLanguageChoice("xx"), null);

  const formatted = formatTelegramSummary({
    base: { amount: "₹1,240", dueDate: "2026-12-28", reminderDate: "2026-12-27" },
    localized: {
      title: "Suspicious Warning",
      summary: ["Scam alert", "Do not call"],
      replyDraft: "I will verify directly.",
    },
    assessment: {
      category: { value: "suspicious_message" },
      urgentProbability: 0.95,
      scamRiskProbability: 0.97,
      asksForSecretsProbability: 0.96,
    },
  });
  assert.match(formatted, /WARNING: High scam\/OTP risk/);
  assert.match(formatted, /Reply draft/);
  assert.match(formatted, /Reminder: 2026-12-27/);

  const kb = buildLanguageKeyboard("en-IN");
  assert.ok(kb.inline_keyboard.length >= 5);
  const allButtons = kb.inline_keyboard.flat();
  assert.equal(allButtons.length, 11);
  assert.equal(allButtons.find((b) => b.callback_data === "lang:en-IN").text, "✓ English");
});

test("Calendar .ics generator escapes fields cleanly and produces valid RFC 5545 output", () => {
  const buf = generateBillReminderIcs({
    title: "Electricity; Bill, 2026",
    amount: "₹1,240",
    dueDate: "2026-12-28",
    summary: ["Pay soon\nAvoid late fee"],
    now: new Date("2026-12-24T00:00:00Z"),
  });
  const text = buf.toString("utf8");
  assert.match(text, /^BEGIN:VCALENDAR\r\n/);
  assert.match(text, /DTSTART;VALUE=DATE:20261228\r\n/);
  assert.match(text, /DTEND;VALUE=DATE:20261229\r\n/);
  assert.match(text, /TRIGGER:-P1D\r\n/);
  assert.match(text, /Electricity\\; Bill\\, 2026/);
  assert.match(text, /END:VCALENDAR\r\n$/);
});

test("SQLite ReminderStore persists language preferences, deduplicates reminders, and finds due items", () => {
  const store = new ReminderStore(":memory:");
  try {
    assert.equal(store.getLanguage("123"), null);
    store.setLanguage("123", "kn-IN");
    assert.equal(store.getLanguage("123"), "kn-IN");
    store.setLanguage("123", "ta-IN");
    assert.equal(store.getLanguage("123"), "ta-IN");

    const r1 = store.addReminder({
      chatId: "123",
      title: "Bijli Bill",
      amount: "₹1,240",
      dueDate: "2026-12-28",
      remindOn: "2026-12-27",
      languageCode: "ta-IN",
    });
    assert.equal(r1.duplicate, false);

    const rDup = store.addReminder({
      chatId: "123",
      title: "Bijli Bill",
      amount: "₹1,240",
      dueDate: "2026-12-28",
      remindOn: "2026-12-27",
      languageCode: "ta-IN",
    });
    assert.equal(rDup.duplicate, true);
    assert.equal(store.listPendingForChat("123").length, 1);
    assert.equal(store.getDueReminders(new Date("2026-12-26T00:00:00Z")).length, 0);
    assert.equal(store.getDueReminders(new Date("2026-12-27T00:00:00Z")).length, 1);

    store.markSent(r1.id);
    assert.equal(store.getDueReminders(new Date("2026-12-27T00:00:00Z")).length, 0);
  } finally {
    store.close();
  }
});

test("Telegram action keyboard exposes Remind/Calendar/Tones and Warn Family for high-risk docs", () => {
  const scamAssessment = { scamRiskProbability: 0.9, asksForSecretsProbability: 0.8 };
  assert.equal(isHighScamRisk(scamAssessment), true);
  const kb = buildResultActionKeyboard({
    base: { dueDate: "2026-12-28", reminderDate: "2026-12-27" },
    assessment: scamAssessment,
  });
  const callbacks = kb.inline_keyboard.flat().map((b) => b.callback_data);
  assert.ok(callbacks.includes("act:remind"));
  assert.ok(callbacks.includes("act:ics"));
  assert.ok(callbacks.includes("tone:formal"));
  assert.ok(callbacks.includes("tone:whatsapp"));
  assert.ok(callbacks.includes("tone:dispute"));
  assert.ok(callbacks.includes("act:scam_card"));
  assert.ok(callbacks.includes("act:review"));
  assert.ok(callbacks.includes("act:lang_menu"));
});

test("VoiceAgentService validates E.164 phone numbers and fails safely when unconfigured", async () => {
  assert.equal(isValidE164Phone("+919876543210"), true);
  assert.equal(isValidE164Phone("9876543210"), false);
  assert.equal(isValidE164Phone("+0123"), false);

  const svc = new VoiceAgentService({});
  assert.equal(svc.isConfigured(), false);
  const res = await svc.triggerReminderCall({ phoneNumber: "+919876543210", title: "Bill" });
  assert.equal(res.placed, false);
  assert.equal(res.reason, "not_configured");

  // Rejects non-HTTPS call URLs
  const insecure = new VoiceAgentService({ callUrl: "http://example.com/call", apiKey: "k", agentId: "a" });
  assert.equal(insecure.isConfigured(), false);

  // SQLite persists family voice_id & phone_number safely
  const store = new ReminderStore(":memory:");
  try {
    store.setVoiceId("99", "svc-test-123", "hi-IN");
    assert.equal(store.getVoiceId("99"), "svc-test-123");
    store.setPhoneNumber("99", "+919876543210", "hi-IN");
    assert.equal(store.getPhoneNumber("99"), "+919876543210");
    store.setVoiceId("99", null);
    assert.equal(store.getVoiceId("99"), null);
    store.setPhoneNumber("99", null);
    assert.equal(store.getPhoneNumber("99"), null);
  } finally {
    store.close();
  }
});

test("Hardening regressions: nonce flood, UUID check, base64 bomb, atomic reminder claim, and ICS escape truncation", () => {
  // 1. Non-UUID session ID rejected cleanly without lookup errors.
  const store = new EncryptedSessionStore({ ttlMs: 60_000, maxSessions: 10, replayWindowMs: 60_000 });
  assert.equal(store.getSession("not-a-uuid"), null);
  assert.equal(store.openRequest({ sessionId: "not-a-uuid", iv: "a".repeat(16), ciphertext: "abc" }, "tts").status, 401);

  // 2. Nonce flooding returns 429 instead of evicting unexpired nonces.
  const clientEcdh = crypto.createECDH("prime256v1");
  clientEcdh.generateKeys();
  const hs = store.createSession(toBase64Url(clientEcdh.getPublicKey(null, "uncompressed")));
  const { c2s } = deriveClientKeys(hs.serverPublicKey, hs.salt, clientEcdh);
  const now = Date.now();
  const firstEnv = {
    sessionId: hs.sessionId,
    ...encryptAesGcm(c2s, Buffer.from(JSON.stringify({ ts: now, nonce: toBase64Url(crypto.randomBytes(16)) })), `${hs.sessionId}|tts-req|v1`),
  };
  assert.equal(store.openRequest(firstEnv, "tts", {}, now).ok, true);
  for (let i = 1; i < 512; i += 1) {
    const env = {
      sessionId: hs.sessionId,
      ...encryptAesGcm(c2s, Buffer.from(JSON.stringify({ ts: now, nonce: toBase64Url(crypto.randomBytes(16)) })), `${hs.sessionId}|tts-req|v1`),
    };
    assert.equal(store.openRequest(env, "tts", {}, now).ok, true);
  }
  const overflowEnv = {
    sessionId: hs.sessionId,
    ...encryptAesGcm(c2s, Buffer.from(JSON.stringify({ ts: now, nonce: toBase64Url(crypto.randomBytes(16)) })), `${hs.sessionId}|tts-req|v1`),
  };
  assert.equal(store.openRequest(overflowEnv, "tts", {}, now).status, 429);
  // First nonce must STILL be blocked as replay.
  assert.equal(store.openRequest(firstEnv, "tts", {}, now).status, 409);

  // 3. Oversized base64 string rejected before decode.
  const huge = "A".repeat(2000);
  assert.equal(validateUploadedDocument({ dataBase64: huge, filename: "x.pdf", maxBytes: 100 }).ok, false);

  // 4. Atomic reminder claim prevents double delivery.
  const remStore = new ReminderStore(":memory:");
  try {
    const r = remStore.addReminder({
      chatId: "42",
      title: "Bill",
      dueDate: "2026-12-28",
      remindOn: "2026-12-27",
      languageCode: "en-IN",
    });
    assert.equal(remStore.claimReminder(r.id), true);
    assert.equal(remStore.claimReminder(r.id), false);
    remStore.releaseClaim(r.id);
    assert.equal(remStore.claimReminder(r.id), true);
    remStore.markSent(r.id);
    assert.equal(remStore.claimReminder(r.id), false);
    assert.equal(remStore.deleteReminder("42", -5), false);
  } finally {
    remStore.close();
  }

  // 5. ICS control chars stripped & no dangling escape.
  const ics = generateBillReminderIcs({
    title: "Test\x00\x07Bill" + "\\".repeat(700),
    dueDate: "2026-12-28",
  }).toString("utf8");
  assert.ok(!ics.includes("\x00") && !ics.includes("\x07"));
});

test("Elder Mode (/simple) and Trusted Family Circle (/family) enforce validation and limits", () => {
  const store = new ReminderStore(":memory:");
  try {
    assert.equal(store.getSimpleMode("10000"), false);
    store.setSimpleMode("10000", true);
    assert.equal(store.getSimpleMode("10000"), true);
    store.setSimpleMode("10000", false);
    assert.equal(store.getSimpleMode("10000"), false);

    // Invalid IDs and self-add throw.
    assert.throws(() => store.addFamilyMember("10000", "abc"), /Invalid Telegram chat ID/);
    assert.throws(() => store.addFamilyMember("10000", "12"), /Invalid Telegram chat ID/);
    assert.throws(() => store.addFamilyMember("10000", "10000"), /own chat ID/);

    // Valid adds, duplicate check, and max 5 cap.
    const ids = ["10001", "10002", "10003", "10004", "10005"];
    for (const id of ids) {
      assert.deepEqual(store.addFamilyMember("10000", id), { duplicate: false });
    }
    assert.deepEqual(store.addFamilyMember("10000", "10001"), { duplicate: true });
    assert.throws(() => store.addFamilyMember("10000", "10006"), /Maximum 5/);
    assert.equal(store.listFamilyMembers("10000").length, 5);

    assert.equal(store.removeFamilyMember("10000", "10003"), true);
    assert.equal(store.removeFamilyMember("10000", "10003"), false);
    assert.equal(store.listFamilyMembers("10000").length, 4);

    store.clearFamilyMembers("10000");
    assert.equal(store.listFamilyMembers("10000").length, 0);
  } finally {
    store.close();
  }
});

test("Smart reminder actions: Mark Paid excludes permanently and Snooze hides until elapsed", () => {
  const store = new ReminderStore(":memory:");
  try {
    const rPaid = store.addReminder({
      chatId: "77",
      title: "Water Bill",
      amount: "₹450",
      dueDate: "2026-12-28",
      remindOn: "2026-12-27",
      languageCode: "hi-IN",
    });
    assert.equal(store.markPaid("999", rPaid.id), false);
    assert.equal(store.markPaid("77", rPaid.id), true);
    assert.equal(store.getDueReminders(new Date("2026-12-28T00:00:00Z")).length, 0);
    assert.equal(store.claimReminder(rPaid.id), false);
    assert.equal(store.listPendingForChat("77").length, 0);

    const rSnooze = store.addReminder({
      chatId: "77",
      title: "Electricity Bill",
      amount: "₹1,240",
      dueDate: "2026-12-28",
      remindOn: "2026-12-27",
      languageCode: "en-IN",
    });
    const baseTime = new Date("2026-12-27T10:00:00Z");
    const snoozedUntil = store.snoozeReminder("77", rSnooze.id, 3, baseTime);
    assert.equal(snoozedUntil, "2026-12-27T13:00:00.000Z");
    // Before 3h elapses, must not be due.
    assert.equal(store.getDueReminders(new Date("2026-12-27T12:00:00Z")).length, 0);
    // After 3h elapses, must be due again.
    assert.equal(store.getDueReminders(new Date("2026-12-27T13:01:00Z")).length, 1);
  } finally {
    store.close();
  }
});

test("Voice agent audio validation accepts real audio formats and blocks spoofed/oversized data", () => {
  const webm = Buffer.concat([Buffer.from([0x1a, 0x45, 0xdf, 0xa3]), Buffer.alloc(32)]);
  const webmRes = validateUploadedAudio({ dataBase64: webm.toString("base64url") });
  assert.equal(webmRes.ok, true);
  assert.equal(webmRes.mimeType, "audio/webm");

  const ogg = Buffer.concat([Buffer.from("OggS"), Buffer.alloc(32)]);
  assert.equal(validateUploadedAudio({ dataBase64: ogg.toString("base64url") }).mimeType, "audio/ogg");

  const wav = Buffer.concat([Buffer.from("RIFF"), Buffer.alloc(4), Buffer.from("WAVE"), Buffer.alloc(20)]);
  assert.equal(validateUploadedAudio({ dataBase64: wav.toString("base64url") }).mimeType, "audio/wav");

  const mp4 = Buffer.concat([Buffer.alloc(4), Buffer.from("ftypmp42"), Buffer.alloc(20)]);
  assert.equal(validateUploadedAudio({ dataBase64: mp4.toString("base64url") }).mimeType, "audio/mp4");

  const mp3 = Buffer.concat([Buffer.from("ID3"), Buffer.alloc(32)]);
  assert.equal(validateUploadedAudio({ dataBase64: mp3.toString("base64url") }).mimeType, "audio/mpeg");

  // Spoofed HTML pretending to be audio must be rejected.
  const fake = Buffer.from("<script>alert(1)</script>");
  assert.equal(validateUploadedAudio({ dataBase64: fake.toString("base64url") }).ok, false);

  // Oversized audio must be rejected before decode.
  assert.equal(validateUploadedAudio({ dataBase64: "A".repeat(400), maxBytes: 100 }).ok, false);
});
