import fs from "node:fs";
import path from "node:path";
import { ALLOWED_LANGUAGE_CODES, LANGUAGES } from "./data/languages.js";
import { EXAMPLE_DOCUMENTS } from "./data/samples.js";
import { validateUploadedAudio, validateUploadedDocument } from "./security/fileValidation.js";
import { applySecurityHeaders } from "./security/headers.js";
import { verifyWebhookSecret } from "./services/telegram.js";

const CONTROL_CHARS_RE = /[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/;

const MIME_TYPES = Object.freeze({
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".ico": "image/x-icon",
});

function isPlainObject(value) {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function sendJson(res, status, payload, { isTls, retryAfterSec } = {}) {
  if (res.writableEnded || res.destroyed) return;
  applySecurityHeaders(res, { isTls, isApi: true });
  if (retryAfterSec) {
    res.setHeader("Retry-After", String(retryAfterSec));
  }
  res.writeHead(status, { "Content-Type": "application/json; charset=utf-8" });
  res.end(JSON.stringify(payload));
}

function getContentTypeEssence(header) {
  if (typeof header !== "string") return "";
  return header.split(";")[0].trim().toLowerCase();
}

function readJsonBody(req, maxBytes) {
  return new Promise((resolve, reject) => {
    if (getContentTypeEssence(req.headers["content-type"]) !== "application/json") {
      const err = new Error("Content-Type must be application/json.");
      err.statusCode = 415;
      reject(err);
      return;
    }

    const clHeader = req.headers["content-length"];
    if (clHeader !== undefined) {
      const declared = Number(clHeader);
      if (!Number.isFinite(declared) || declared < 0 || declared > maxBytes) {
        const err = new Error("Request body too large.");
        err.statusCode = 413;
        reject(err);
        req.destroy();
        return;
      }
    }

    const chunks = [];
    let total = 0;
    let settled = false;

    const fail = (err) => {
      if (settled) return;
      settled = true;
      chunks.length = 0;
      reject(err);
    };

    req.on("data", (chunk) => {
      if (settled) return;
      total += chunk.length;
      if (total > maxBytes) {
        const err = new Error("Request body too large.");
        err.statusCode = 413;
        fail(err);
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      if (settled) return;
      settled = true;
      let parsed;
      try {
        parsed = JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}");
      } catch {
        const err = new Error("Malformed JSON payload.");
        err.statusCode = 400;
        reject(err);
        return;
      }
      if (!isPlainObject(parsed)) {
        const err = new Error("JSON body must be an object.");
        err.statusCode = 400;
        reject(err);
        return;
      }
      resolve(parsed);
    });
    req.on("error", fail);
    req.once("aborted", () => {
      const err = new Error("Request aborted.");
      err.statusCode = 400;
      fail(err);
    });
  });
}

function isSameOrigin(req, { isTls = false } = {}) {
  const secFetchSite = req.headers["sec-fetch-site"];
  if (typeof secFetchSite === "string" && secFetchSite.toLowerCase() === "cross-site") {
    return false;
  }

  const origin = req.headers.origin;
  const host = req.headers.host;
  if (origin === undefined) return true; // Non-browser clients (curl/tests)
  if (origin === "null" || !host) return false;
  try {
    const parsed = new URL(origin);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return false;
    if (isTls && parsed.protocol !== "https:") return false;
    return parsed.host === host;
  } catch {
    return false;
  }
}

export function resolveSafePublicPath(publicDir, requestPath) {
  let decoded;
  try {
    decoded = decodeURIComponent(requestPath);
  } catch {
    return null;
  }
  if (decoded.includes("\0") || decoded.includes("\\")) return null;

  const relative = decoded === "/" ? "index.html" : decoded.replace(/^\/+/, "");
  if (relative.split("/").some((segment) => segment.startsWith(".") || segment === "..")) {
    return null;
  }

  const root = path.resolve(publicDir);
  const fullPath = path.resolve(root, relative);
  if (!fullPath.startsWith(root + path.sep)) {
    return null;
  }
  return fullPath;
}

export function createRouter({
  config,
  publicDir,
  sarvam,
  pipeline,
  telegram,
  sessions,
  rateLimiter,
  pipelineRateLimiter,
  webhookRateLimiter,
  isTls = false,
}) {
  const getClientIp = (req) => req.socket?.remoteAddress || "unknown";
  const realPublicRoot = fs.realpathSync(path.resolve(publicDir));
  const whLimiter = webhookRateLimiter || rateLimiter;

  async function openEncryptedEndpoint(req, res, { purpose, limiter, maxBytes, rateKeyPrefix }) {
    if (!isSameOrigin(req, { isTls })) {
      sendJson(res, 403, { error: "Cross-origin requests are not allowed." }, { isTls });
      return null;
    }
    const limit = limiter.check(`${rateKeyPrefix}:${getClientIp(req)}`);
    if (!limit.allowed) {
      sendJson(
        res,
        429,
        { error: "Too many requests. Please try again shortly." },
        { isTls, retryAfterSec: limit.retryAfterSec }
      );
      return null;
    }

    let envelope;
    try {
      envelope = await readJsonBody(req, maxBytes);
    } catch (err) {
      sendJson(res, err.statusCode || 400, { error: err.message || "Invalid request body." }, { isTls });
      return null;
    }

    const opened = sessions.openRequest(envelope, purpose, {
      maxCiphertextB64uLen: maxBytes,
    });
    if (!opened.ok) {
      sendJson(res, opened.status, { error: opened.error }, { isTls });
      return null;
    }
    return opened;
  }

  return async function handleRequest(req, res) {
    let pathname = "/";
    try {
      pathname = new URL(req.url || "/", "http://localhost").pathname;
    } catch {
      sendJson(res, 400, { error: "Invalid request URL." }, { isTls });
      return;
    }

    // Telegram webhook (rate-limited, constant-time secret check)
    if (req.method === "POST" && (pathname === "/telegram/webhook" || pathname === "/api/telegram/webhook")) {
      const limit = whLimiter.check(`wh:${getClientIp(req)}`);
      if (!limit.allowed) {
        sendJson(res, 429, { error: "Too many requests." }, { isTls, retryAfterSec: limit.retryAfterSec });
        return;
      }
      if (!telegram || !telegram.isEnabled() || !config.telegram.webhookSecret) {
        sendJson(res, 503, { error: "Telegram webhook is not configured." }, { isTls });
        return;
      }
      const providedSecret = req.headers["x-telegram-bot-api-secret-token"];
      if (!verifyWebhookSecret(providedSecret, config.telegram.webhookSecret)) {
        sendJson(res, 401, { error: "Unauthorized." }, { isTls });
        return;
      }
      let update;
      try {
        update = await readJsonBody(req, 256 * 1024);
      } catch (err) {
        sendJson(res, err.statusCode || 400, { error: "Invalid webhook payload." }, { isTls });
        return;
      }
      sendJson(res, 200, { ok: true }, { isTls });
      telegram.handleUpdate(update).catch((err) => {
        console.error("Telegram webhook processing error:", telegram.redact(err));
      });
      return;
    }

    if (pathname.startsWith("/api/")) {
      if (req.method === "GET" && pathname === "/api/health") {
        sendJson(res, 200, { status: "ok", encryptedTransport: true }, { isTls });
        return;
      }

      if (req.method === "GET" && pathname === "/api/languages") {
        sendJson(res, 200, { languages: LANGUAGES }, { isTls });
        return;
      }

      if (req.method === "GET" && (pathname === "/api/config" || pathname === "/api/samples")) {
        sendJson(
          res,
          200,
          {
            languages: LANGUAGES,
            examples: EXAMPLE_DOCUMENTS,
            maxUploadBytes: config.security.maxUploadBytes,
            models: {
              docAi: config.sarvam.docAiModel,
              prism: config.sarvam.prismModel,
              chat: config.sarvam.chatModel,
              tokenFactory: config.sarvam.tokenFactoryModel,
              translate: config.sarvam.translateModel,
              tts: config.sarvam.ttsModel,
              stt: config.sarvam.sttModel,
              dictate: "dictate",
              voiceCloning: "content-studio-ivc",
              voiceAgentConfigured: Boolean(config.voiceAgent.callUrl && config.voiceAgent.apiKey && config.voiceAgent.agentId),
            },
          },
          { isTls }
        );
        return;
      }

      if (req.method === "POST" && pathname === "/api/crypto/handshake") {
        if (!isSameOrigin(req, { isTls })) {
          sendJson(res, 403, { error: "Cross-origin requests are not allowed." }, { isTls });
          return;
        }
        const limit = rateLimiter.check(`hs:${getClientIp(req)}`);
        if (!limit.allowed) {
          sendJson(res, 429, { error: "Too many handshake requests." }, { isTls, retryAfterSec: limit.retryAfterSec });
          return;
        }
        try {
          const body = await readJsonBody(req, config.security.maxBodyBytes);
          const session = sessions.createSession(body.clientPublicKey);
          sendJson(res, 200, session, { isTls });
        } catch (err) {
          sendJson(res, err.statusCode || 400, { error: "Invalid handshake request." }, { isTls });
        }
        return;
      }

      if (req.method === "POST" && pathname === "/api/pipeline/analyze") {
        const opened = await openEncryptedEndpoint(req, res, {
          purpose: "analyze",
          limiter: pipelineRateLimiter,
          maxBytes: config.security.maxEncryptedUploadBodyBytes,
          rateKeyPrefix: "analyze",
        });
        if (!opened) return;

        const { file: rawFile, text, targetLanguage, ocrLanguage } = opened.payload;
        if (typeof targetLanguage !== "string" || !ALLOWED_LANGUAGE_CODES.has(targetLanguage)) {
          sendJson(res, 400, { error: "Unsupported target language code." }, { isTls });
          return;
        }

        let validatedFile = null;
        if (rawFile !== undefined && rawFile !== null) {
          if (!isPlainObject(rawFile)) {
            sendJson(res, 400, { error: "Invalid file object." }, { isTls });
            return;
          }
          const fileCheck = validateUploadedDocument({
            dataBase64: rawFile.data,
            filename: rawFile.name,
            maxBytes: config.security.maxUploadBytes,
          });
          if (!fileCheck.ok) {
            sendJson(res, 400, { error: fileCheck.error }, { isTls });
            return;
          }
          validatedFile = fileCheck;
        } else if (typeof text !== "string" || !text.trim()) {
          sendJson(res, 400, { error: "Provide either a document file or text to analyze." }, { isTls });
          return;
        }

        const safeOcrLang =
          typeof ocrLanguage === "string" &&
          (ocrLanguage === "indic" || ALLOWED_LANGUAGE_CODES.has(ocrLanguage))
            ? ocrLanguage
            : "indic";

        try {
          const result = await pipeline.analyze({
            file: validatedFile,
            text: validatedFile ? null : text,
            targetLanguage,
            ocrLanguage: safeOcrLang,
          });
          const sealed = sessions.sealResponse(
            opened.sessionId,
            Buffer.from(JSON.stringify(result), "utf8"),
            "analyze"
          );
          sendJson(res, 200, sealed, { isTls });
        } catch (err) {
          const status = typeof err?.statusCode === "number" ? err.statusCode : 502;
          console.error("Pipeline error:", err.message);
          sendJson(
            res,
            status >= 400 && status < 600 ? status : 502,
            { error: status === 400 ? err.message : "Document analysis pipeline failed. Please try again." },
            { isTls }
          );
        }
        return;
      }

      if (req.method === "POST" && pathname === "/api/translate") {
        const opened = await openEncryptedEndpoint(req, res, {
          purpose: "translate",
          limiter: rateLimiter,
          maxBytes: config.security.maxBodyBytes * 2,
          rateKeyPrefix: "translate",
        });
        if (!opened) return;

        const { title, summary, replyDraft, spokenSummary, targetLanguage } = opened.payload;
        if (typeof targetLanguage !== "string" || !ALLOWED_LANGUAGE_CODES.has(targetLanguage)) {
          sendJson(res, 400, { error: "Unsupported target language code." }, { isTls });
          return;
        }
        if (
          typeof title !== "string" ||
          CONTROL_CHARS_RE.test(title) ||
          !Array.isArray(summary) ||
          summary.length > 5 ||
          !summary.every((s) => typeof s === "string" && !CONTROL_CHARS_RE.test(s)) ||
          typeof spokenSummary !== "string" ||
          CONTROL_CHARS_RE.test(spokenSummary) ||
          (replyDraft !== undefined && (typeof replyDraft !== "string" || CONTROL_CHARS_RE.test(replyDraft)))
        ) {
          sendJson(res, 400, { error: "Invalid translation payload." }, { isTls });
          return;
        }

        try {
          const localized = await pipeline.translateBundle({
            title: title.slice(0, 200),
            summary: summary.map((s) => s.slice(0, 400)),
            replyDraft: typeof replyDraft === "string" ? replyDraft.slice(0, 1500) : "",
            spokenSummary: spokenSummary.slice(0, 1200),
            targetLanguage,
          });
          const sealed = sessions.sealResponse(
            opened.sessionId,
            Buffer.from(JSON.stringify(localized), "utf8"),
            "translate"
          );
          sendJson(res, 200, sealed, { isTls });
        } catch (err) {
          console.error("Translation error:", err.message);
          sendJson(res, 502, { error: "Unable to translate right now." }, { isTls });
        }
        return;
      }

      if (req.method === "POST" && pathname === "/api/reply/rewrite") {
        const opened = await openEncryptedEndpoint(req, res, {
          purpose: "rewrite",
          limiter: rateLimiter,
          maxBytes: config.security.maxBodyBytes * 2,
          rateKeyPrefix: "rewrite",
        });
        if (!opened) return;

        const { documentText, tone, targetLanguage } = opened.payload;
        if (typeof targetLanguage !== "string" || !ALLOWED_LANGUAGE_CODES.has(targetLanguage)) {
          sendJson(res, 400, { error: "Unsupported target language code." }, { isTls });
          return;
        }
        const allowedTones = new Set(["formal", "whatsapp", "dispute"]);
        if (typeof tone !== "string" || !allowedTones.has(tone)) {
          sendJson(res, 400, { error: "Unsupported tone." }, { isTls });
          return;
        }
        const docCheck = sarvam.validateDocumentText(documentText);
        if (!docCheck.ok) {
          sendJson(res, 400, { error: docCheck.error }, { isTls });
          return;
        }

        try {
          const rewritten = await sarvam.rewriteReplyDraft({
            documentText: docCheck.text,
            tone,
          });
          const localizedDraft =
            targetLanguage === "en-IN"
              ? rewritten.draft
              : await sarvam.translateText({
                  text: rewritten.draft,
                  sourceLanguage: "en-IN",
                  targetLanguage,
                });
          const sealed = sessions.sealResponse(
            opened.sessionId,
            Buffer.from(JSON.stringify({ tone: rewritten.tone, draft: localizedDraft }), "utf8"),
            "rewrite"
          );
          sendJson(res, 200, sealed, { isTls });
        } catch (err) {
          console.error("Rewrite error:", err.message);
          sendJson(res, 502, { error: "Unable to rewrite draft right now." }, { isTls });
        }
        return;
      }

      if (req.method === "POST" && pathname === "/api/review") {
        const opened = await openEncryptedEndpoint(req, res, {
          purpose: "review",
          limiter: pipelineRateLimiter,
          maxBytes: config.security.maxBodyBytes * 2,
          rateKeyPrefix: "review",
        });
        if (!opened) return;

        const { documentText, assessment, targetLanguage } = opened.payload;
        if (typeof targetLanguage !== "string" || !ALLOWED_LANGUAGE_CODES.has(targetLanguage)) {
          sendJson(res, 400, { error: "Unsupported target language code." }, { isTls });
          return;
        }
        const docCheck = sarvam.validateDocumentText(documentText);
        if (!docCheck.ok) {
          sendJson(res, 400, { error: docCheck.error }, { isTls });
          return;
        }

        try {
          const reviewed = await sarvam.secondOpinionReview({
            documentText: docCheck.text,
            assessment: isPlainObject(assessment) ? assessment : {},
          });
          const localizedReview =
            targetLanguage === "en-IN"
              ? reviewed.review
              : await sarvam.translateText({
                  text: reviewed.review,
                  sourceLanguage: "en-IN",
                  targetLanguage,
                });
          const sealed = sessions.sealResponse(
            opened.sessionId,
            Buffer.from(JSON.stringify({ model: reviewed.model, review: localizedReview }), "utf8"),
            "review"
          );
          sendJson(res, 200, sealed, { isTls });
        } catch (err) {
          console.error("Second opinion error:", err.message);
          sendJson(res, 502, { error: "Unable to run second-opinion review right now." }, { isTls });
        }
        return;
      }

      if (req.method === "POST" && pathname === "/api/agent/ask") {
        const opened = await openEncryptedEndpoint(req, res, {
          purpose: "agent",
          limiter: pipelineRateLimiter,
          maxBytes: 3 * 1024 * 1024,
          rateKeyPrefix: "agent",
        });
        if (!opened) return;

        const { text, audio: rawAudio, targetLanguage, history } = opened.payload;
        if (typeof targetLanguage !== "string" || !ALLOWED_LANGUAGE_CODES.has(targetLanguage)) {
          sendJson(res, 400, { error: "Unsupported target language code." }, { isTls });
          return;
        }

        const safeHistory = [];
        if (history !== undefined) {
          if (!Array.isArray(history) || history.length > 6) {
            sendJson(res, 400, { error: "Invalid conversation history." }, { isTls });
            return;
          }
          for (const turn of history) {
            if (
              !isPlainObject(turn) ||
              (turn.role !== "user" && turn.role !== "assistant") ||
              typeof turn.text !== "string" ||
              turn.text.length > 600 ||
              CONTROL_CHARS_RE.test(turn.text)
            ) {
              sendJson(res, 400, { error: "Invalid history entry." }, { isTls });
              return;
            }
            safeHistory.push({ role: turn.role, text: turn.text.trim() });
          }
        }

        let questionText = "";
        let usedStt = false;
        if (rawAudio !== undefined && rawAudio !== null) {
          if (!isPlainObject(rawAudio)) {
            sendJson(res, 400, { error: "Invalid audio payload." }, { isTls });
            return;
          }
          const audioCheck = validateUploadedAudio({
            dataBase64: rawAudio.data,
            maxBytes: 2 * 1024 * 1024,
          });
          if (!audioCheck.ok) {
            sendJson(res, 400, { error: audioCheck.error }, { isTls });
            return;
          }
          try {
            const stt = await sarvam.transcribeAudio({
              buffer: audioCheck.buffer,
              filename: audioCheck.filename,
              mimeType: audioCheck.mimeType,
              languageCode: "unknown",
            });
            questionText = stt.transcript;
            usedStt = true;
          } catch (err) {
            console.error("Voice agent STT error:", err.message);
            sendJson(res, 502, { error: "Could not understand your voice clip. Please try again or type your question." }, { isTls });
            return;
          }
        } else if (typeof text === "string") {
          const cleaned = text.trim();
          if (!cleaned || cleaned.length > 500 || CONTROL_CHARS_RE.test(cleaned)) {
            sendJson(res, 400, { error: "Question must be 1 to 500 characters." }, { isTls });
            return;
          }
          questionText = cleaned;
        } else {
          sendJson(res, 400, { error: "Please speak or type a question." }, { isTls });
          return;
        }

        try {
          const englishReply = await sarvam.answerSiteHelp({
            question: questionText,
            history: safeHistory,
          });
          const localizedReply =
            targetLanguage === "en-IN"
              ? englishReply
              : await sarvam.translateText({
                  text: englishReply,
                  sourceLanguage: "en-IN",
                  targetLanguage,
                });

          let audioBase64 = null;
          try {
            const audioBuffer = await sarvam.synthesizeSpeech({
              text: localizedReply,
              languageCode: targetLanguage,
            });
            audioBase64 = audioBuffer.toString("base64");
          } catch (ttsErr) {
            console.error("Voice agent TTS error:", ttsErr.message);
          }

          const sealed = sessions.sealResponse(
            opened.sessionId,
            Buffer.from(
              JSON.stringify({
                transcript: questionText,
                usedStt,
                reply: localizedReply,
                languageCode: targetLanguage,
                audioBase64,
                contentType: audioBase64 ? "audio/mpeg" : null,
                models: {
                  stt: usedStt ? config.sarvam.sttModel : null,
                  chat: config.sarvam.chatModel,
                  translate: targetLanguage === "en-IN" ? null : config.sarvam.translateModel,
                  tts: audioBase64 ? config.sarvam.ttsModel : null,
                },
              }),
              "utf8"
            ),
            "agent"
          );
          sendJson(res, 200, sealed, { isTls });
        } catch (err) {
          console.error("Voice agent error:", err.message);
          sendJson(res, 502, { error: "Voice guide is unavailable right now. Please try again." }, { isTls });
        }
        return;
      }

      if (req.method === "POST" && pathname === "/api/tts") {
        const opened = await openEncryptedEndpoint(req, res, {
          purpose: "tts",
          limiter: rateLimiter,
          maxBytes: config.security.maxBodyBytes,
          rateKeyPrefix: "tts",
        });
        if (!opened) return;

        const validated = sarvam.validateTtsInput(opened.payload);
        if (!validated.ok) {
          sendJson(res, 400, { error: validated.error }, { isTls });
          return;
        }

        try {
          const audioBuffer = await sarvam.synthesizeSpeech({
            text: validated.text,
            languageCode: validated.languageCode,
          });
          const sealed = sessions.sealResponse(opened.sessionId, audioBuffer, "tts");
          sendJson(res, 200, { ...sealed, contentType: "audio/mpeg" }, { isTls });
        } catch (err) {
          console.error("TTS synthesis error:", err.message);
          sendJson(res, 502, { error: "Unable to synthesize speech right now." }, { isTls });
        }
        return;
      }

      sendJson(res, 404, { error: "API route not found." }, { isTls });
      return;
    }

    if (req.method !== "GET" && req.method !== "HEAD") {
      applySecurityHeaders(res, { isTls });
      res.writeHead(405, { Allow: "GET, HEAD" });
      res.end("Method Not Allowed");
      return;
    }

    const filePath = resolveSafePublicPath(publicDir, pathname);
    if (!filePath) {
      applySecurityHeaders(res, { isTls });
      res.writeHead(403);
      res.end("Forbidden");
      return;
    }

    const ext = path.extname(filePath).toLowerCase();
    const contentType = MIME_TYPES[ext];
    if (!contentType) {
      applySecurityHeaders(res, { isTls });
      res.writeHead(404);
      res.end("Not Found");
      return;
    }

    // Resolve symlinks to prevent symlink-escape attacks out of publicDir.
    fs.realpath(filePath, (rpErr, realPath) => {
      if (rpErr || !realPath.startsWith(realPublicRoot + path.sep)) {
        applySecurityHeaders(res, { isTls });
        res.writeHead(404);
        res.end("Not Found");
        return;
      }
      fs.stat(realPath, (err, stats) => {
        if (err || !stats.isFile()) {
          applySecurityHeaders(res, { isTls });
          res.writeHead(404);
          res.end("Not Found");
          return;
        }
        applySecurityHeaders(res, { isTls });
        res.writeHead(200, {
          "Content-Type": contentType,
          "Content-Length": stats.size,
        });
        if (req.method === "HEAD") {
          res.end();
          return;
        }
        const stream = fs.createReadStream(realPath);
        stream.on("error", () => {
          if (!res.writableEnded) res.destroy();
        });
        res.on("error", () => {
          stream.destroy();
        });
        stream.pipe(res);
      });
    });
  };
}
