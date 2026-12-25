import { ALLOWED_LANGUAGE_CODES } from "./data/languages.js";

function ALLOWED_DEFAULT_LANG(value) {
  const code = value?.trim() || "hi-IN";
  return ALLOWED_LANGUAGE_CODES.has(code) ? code : "hi-IN";
}

function parsePositiveInt(value, fallback, { min = 1, max = Number.MAX_SAFE_INTEGER } = {}) {
  if (value === undefined || value === "") return fallback;
  const parsed = Number.parseInt(value, 10);
  if (!Number.isInteger(parsed) || parsed < min || parsed > max) {
    throw new Error(`Invalid integer configuration value: ${value}`);
  }
  return parsed;
}

function parseNumberInRange(value, fallback, min, max) {
  if (value === undefined || value === "") return fallback;
  const parsed = Number(value);
  if (!Number.isFinite(parsed) || parsed < min || parsed > max) {
    throw new Error(`Invalid numeric configuration value: ${value}`);
  }
  return parsed;
}

export function loadConfig(env = process.env) {
  const apiKey = env.SARVAM_API_KEY?.trim();
  if (!apiKey) {
    throw new Error("SARVAM_API_KEY is required in the environment (.env).");
  }

  const tlsCertPath = env.TLS_CERT_PATH?.trim() || null;
  const tlsKeyPath = env.TLS_KEY_PATH?.trim() || null;
  if (Boolean(tlsCertPath) !== Boolean(tlsKeyPath)) {
    throw new Error("Both TLS_CERT_PATH and TLS_KEY_PATH must be set together.");
  }

  const allowedSampleRates = new Set([8000, 16000, 22050, 24000]);
  const sampleRate = parsePositiveInt(env.SARVAM_TTS_SAMPLE_RATE, 24000, { min: 8000, max: 24000 });
  if (!allowedSampleRates.has(sampleRate)) {
    throw new Error("SARVAM_TTS_SAMPLE_RATE must be one of 8000, 16000, 22050, 24000.");
  }

  const maxUploadBytes = parsePositiveInt(env.MAX_UPLOAD_BYTES, 5 * 1024 * 1024, {
    min: 1024,
    max: 15 * 1024 * 1024,
  });

  const telegramBotToken = env.TELEGRAM_BOT_TOKEN?.trim() || null;
  const telegramWebhookSecret = env.TELEGRAM_WEBHOOK_SECRET?.trim() || null;
  const telegramPolling = env.TELEGRAM_POLLING?.trim().toLowerCase() === "true";
  const telegramAllowedChatIds = new Set(
    (env.TELEGRAM_ALLOWED_CHAT_IDS || "")
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean)
  );

  return Object.freeze({
    env: env.NODE_ENV || "development",
    host: env.HOST?.trim() || "127.0.0.1",
    port: parsePositiveInt(env.PORT, 3000, { min: 1, max: 65535 }),
    sarvam: Object.freeze({
      apiKey,
      ttsModel: env.SARVAM_TTS_MODEL?.trim() || "bulbul:v4-flash",
      ttsSpeaker: env.SARVAM_TTS_SPEAKER?.trim() || "shubh_enhi_ads",
      ttsSampleRate: sampleRate,
      ttsPace: parseNumberInRange(env.SARVAM_TTS_PACE, 1, 0.5, 2.0),
      sttModel: env.SARVAM_STT_MODEL?.trim() || "saaras:v4",
      chatModel: env.SARVAM_CHAT_MODEL?.trim() || "sarvam-105b-conversations",
      tokenFactoryModel: env.SARVAM_TOKEN_FACTORY_MODEL?.trim() || "gemma4",
      prismModel: env.SARVAM_PRISM_MODEL?.trim() || "sarvam-prism",
      translateModel: env.SARVAM_TRANSLATE_MODEL?.trim() || "mayura:v1",
      docAiModel: env.SARVAM_DOC_AI_MODEL?.trim() || "sarvam-vision-v1",
      docAiPollIntervalMs: parsePositiveInt(env.DOC_AI_POLL_INTERVAL_MS, 1500, { min: 500, max: 10000 }),
      docAiTimeoutMs: parsePositiveInt(env.DOC_AI_TIMEOUT_MS, 90000, { min: 5000, max: 180000 }),
      maxTextLength: 3500,
      maxDocumentTextLength: 16000,
    }),
    reminders: Object.freeze({
      dbPath: env.REMINDERS_DB_PATH?.trim() || "data/kaagaz.db",
      checkIntervalMs: parsePositiveInt(env.REMINDER_CHECK_INTERVAL_MS, 60_000, { min: 10_000, max: 3_600_000 }),
    }),
    voiceAgent: Object.freeze({
      callUrl: env.SAMVAAD_CALL_URL?.trim() || null,
      apiKey: env.SAMVAAD_API_KEY?.trim() || null,
      agentId: env.SAMVAAD_AGENT_ID?.trim() || null,
    }),
    telegram: Object.freeze({
      botToken: telegramBotToken,
      webhookSecret: telegramWebhookSecret,
      polling: telegramPolling,
      defaultLanguage: ALLOWED_DEFAULT_LANG(env.TELEGRAM_DEFAULT_LANGUAGE),
      allowedChatIds: telegramAllowedChatIds,
      apiBaseUrl: "https://api.telegram.org",
    }),
    security: Object.freeze({
      maxBodyBytes: 16 * 1024,
      maxUploadBytes,
      // Base64url expands binary by ~4/3 plus JSON envelope overhead.
      maxEncryptedUploadBodyBytes: Math.ceil((maxUploadBytes * 4) / 3) + 64 * 1024,
      requestTimeoutMs: parsePositiveInt(env.REQUEST_TIMEOUT_MS, 30000, { min: 1000, max: 120000 }),
      pipelineTimeoutMs: parsePositiveInt(env.PIPELINE_TIMEOUT_MS, 120000, { min: 10000, max: 240000 }),
      rateLimitMax: parsePositiveInt(env.RATE_LIMIT_MAX_REQUESTS, 30, { min: 1, max: 1000 }),
      pipelineRateLimitMax: parsePositiveInt(env.PIPELINE_RATE_LIMIT_MAX, 10, { min: 1, max: 200 }),
      rateLimitWindowMs: parsePositiveInt(env.RATE_LIMIT_WINDOW_MS, 60000, { min: 1000, max: 3600000 }),
      sessionTtlMs: parsePositiveInt(env.CRYPTO_SESSION_TTL_MS, 15 * 60 * 1000, { min: 10000, max: 86400000 }),
      maxSessions: parsePositiveInt(env.CRYPTO_MAX_SESSIONS, 1000, { min: 10, max: 50000 }),
      replayWindowMs: 60 * 1000,
    }),
    tls: tlsCertPath && tlsKeyPath ? Object.freeze({ certPath: tlsCertPath, keyPath: tlsKeyPath }) : null,
  });
}
