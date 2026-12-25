import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { loadConfig } from "./config.js";
import { createRouter } from "./router.js";
import { EncryptedSessionStore } from "./security/crypto.js";
import { applySecurityHeaders } from "./security/headers.js";
import { RateLimiter } from "./security/rateLimit.js";
import { KaagazPipeline } from "./services/pipeline.js";
import { ReminderStore } from "./services/reminders.js";
import { SarvamService } from "./services/sarvam.js";
import { TelegramBotService } from "./services/telegram.js";
import { VoiceAgentService } from "./services/voiceAgent.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const publicDir = path.resolve(__dirname, "..", "public");

const config = loadConfig();

function redactSecrets(value) {
  let msg = value instanceof Error ? value.message : String(value);
  if (config.sarvam.apiKey) msg = msg.replaceAll(config.sarvam.apiKey, "[REDACTED]");
  if (config.telegram.botToken) msg = msg.replaceAll(config.telegram.botToken, "[REDACTED]");
  if (config.telegram.webhookSecret) msg = msg.replaceAll(config.telegram.webhookSecret, "[REDACTED]");
  return msg;
}

const sessions = new EncryptedSessionStore({
  ttlMs: config.security.sessionTtlMs,
  maxSessions: config.security.maxSessions,
  replayWindowMs: config.security.replayWindowMs,
});
const rateLimiter = new RateLimiter({
  maxRequests: config.security.rateLimitMax,
  windowMs: config.security.rateLimitWindowMs,
});
const pipelineRateLimiter = new RateLimiter({
  maxRequests: config.security.pipelineRateLimitMax,
  windowMs: config.security.rateLimitWindowMs,
});
const webhookRateLimiter = new RateLimiter({
  maxRequests: 60,
  windowMs: config.security.rateLimitWindowMs,
});
const sarvam = new SarvamService(config.sarvam, {
  timeoutMs: config.security.requestTimeoutMs,
});
const pipeline = new KaagazPipeline({
  sarvam,
  config: config.sarvam,
});
const reminderStore = new ReminderStore(config.reminders.dbPath);
const voiceAgent = new VoiceAgentService(config.voiceAgent);
const telegram = new TelegramBotService({
  telegramConfig: config.telegram,
  maxUploadBytes: config.security.maxUploadBytes,
  pipeline,
  sarvam,
  rateLimiter: pipelineRateLimiter,
  reminderStore,
  voiceAgent,
  reminderCheckIntervalMs: config.reminders.checkIntervalMs,
});

const isTls = Boolean(config.tls);
const routeRequest = createRouter({
  config,
  publicDir,
  sarvam,
  pipeline,
  telegram,
  sessions,
  rateLimiter,
  pipelineRateLimiter,
  webhookRateLimiter,
  isTls,
});

function safeHandler(req, res) {
  Promise.resolve(routeRequest(req, res)).catch((err) => {
    console.error("Unhandled request error:", redactSecrets(err));
    if (!res.writableEnded && !res.destroyed) {
      applySecurityHeaders(res, { isTls, isApi: true });
      res.writeHead(500, { "Content-Type": "application/json; charset=utf-8" });
      res.end(JSON.stringify({ error: "Internal server error." }));
    }
  });
}

const server = isTls
  ? https.createServer(
      {
        cert: fs.readFileSync(config.tls.certPath),
        key: fs.readFileSync(config.tls.keyPath),
        minVersion: "TLSv1.3",
      },
      safeHandler
    )
  : http.createServer(safeHandler);

server.requestTimeout = config.security.pipelineTimeoutMs + 10000;
server.headersTimeout = 10000;
server.keepAliveTimeout = 5000;
server.maxHeadersCount = 64;

const cleanupInterval = setInterval(() => {
  sessions.prune();
  rateLimiter.prune();
  pipelineRateLimiter.prune();
  webhookRateLimiter.prune();
  telegram.pruneLastResults();
}, 60_000);
cleanupInterval.unref();

const protocol = isTls ? "https" : "http";
server.listen(config.port, config.host, () => {
  console.log(
    `Kaagaz server listening at ${protocol}://${config.host}:${config.port} (ECDH + AES-256-GCM)`
  );
  if (telegram.isEnabled()) {
    telegram.startReminderScheduler();
    if (config.telegram.polling) {
      telegram.startPolling();
    } else if (config.telegram.webhookSecret) {
      console.log("Telegram bot webhook ready at POST /telegram/webhook");
    } else {
      console.log("Telegram token set, but neither TELEGRAM_POLLING=true nor TELEGRAM_WEBHOOK_SECRET is configured.");
    }
  } else {
    console.log("Telegram bot disabled (set TELEGRAM_BOT_TOKEN in .env to enable).");
  }
});

function shutdown(signal) {
  console.log(`Received ${signal}, shutting down gracefully...`);
  telegram.stopPolling();
  telegram.stopReminderScheduler();
  clearInterval(cleanupInterval);
  reminderStore.close();
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(1), 5000).unref();
}

process.on("SIGINT", () => shutdown("SIGINT"));
process.on("SIGTERM", () => shutdown("SIGTERM"));
process.on("unhandledRejection", (reason) => {
  console.error("Unhandled promise rejection:", redactSecrets(reason));
});
process.on("uncaughtException", (err) => {
  console.error("Uncaught exception:", redactSecrets(err));
  shutdown("uncaughtException");
});
