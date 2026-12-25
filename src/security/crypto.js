import crypto from "node:crypto";

const GCM_IV_BYTES = 12;
const GCM_TAG_BYTES = 16;
const SALT_BYTES = 32;
const P256_RAW_PUBLIC_KEY_BYTES = 65;
const P256_RAW_PUBLIC_KEY_B64U_LEN = 87; // ceil(65 * 4 / 3) without padding
const GCM_IV_B64U_LEN = 16;
const MAX_NONCES_PER_SESSION = 512;
const UUID_V4_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const BASE64URL_RE = /^[A-Za-z0-9_-]+$/;

export function toBase64Url(buffer) {
  return Buffer.from(buffer).toString("base64url");
}

export function fromBase64Url(value, { maxLen } = {}) {
  if (typeof value !== "string" || value.length === 0) {
    throw new Error("Invalid base64url encoding.");
  }
  if (maxLen !== undefined && value.length > maxLen) {
    throw new Error("Encoded value exceeds allowed length.");
  }
  if (!BASE64URL_RE.test(value)) {
    throw new Error("Invalid base64url encoding.");
  }
  return Buffer.from(value, "base64url");
}

function isPlainObject(value) {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function deriveDirectionalKey(sharedSecret, salt, info) {
  return Buffer.from(
    crypto.hkdfSync("sha256", sharedSecret, salt, Buffer.from(info, "utf8"), 32)
  );
}

export function encryptAesGcm(key, plaintext, aad) {
  const iv = crypto.randomBytes(GCM_IV_BYTES);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  cipher.setAAD(Buffer.from(aad, "utf8"));
  const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    iv: toBase64Url(iv),
    ciphertext: toBase64Url(Buffer.concat([encrypted, tag])),
  };
}

export function decryptAesGcm(key, { iv, ciphertext }, aad, { maxCiphertextB64uLen } = {}) {
  if (typeof iv !== "string" || iv.length !== GCM_IV_B64U_LEN) {
    throw new Error("Invalid IV length.");
  }
  const ivBuf = fromBase64Url(iv, { maxLen: GCM_IV_B64U_LEN });
  const combined = fromBase64Url(ciphertext, { maxLen: maxCiphertextB64uLen });

  if (ivBuf.length !== GCM_IV_BYTES) {
    throw new Error("Invalid IV length.");
  }
  if (combined.length < GCM_TAG_BYTES) {
    throw new Error("Invalid ciphertext length.");
  }

  const tag = combined.subarray(combined.length - GCM_TAG_BYTES);
  const data = combined.subarray(0, combined.length - GCM_TAG_BYTES);

  const decipher = crypto.createDecipheriv("aes-256-gcm", key, ivBuf);
  decipher.setAAD(Buffer.from(aad, "utf8"));
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(data), decipher.final()]);
}

export class EncryptedSessionStore {
  constructor({ ttlMs = 15 * 60 * 1000, maxSessions = 1000, replayWindowMs = 60 * 1000 } = {}) {
    this.ttlMs = ttlMs;
    this.maxSessions = maxSessions;
    this.replayWindowMs = replayWindowMs;
    this.sessions = new Map();
  }

  createSession(clientPublicKeyB64u, now = Date.now()) {
    this.prune(now);
    if (this.sessions.size >= this.maxSessions) {
      const oldestKey = this.sessions.keys().next().value;
      if (oldestKey) this.destroySession(oldestKey);
    }

    if (typeof clientPublicKeyB64u !== "string" || clientPublicKeyB64u.length !== P256_RAW_PUBLIC_KEY_B64U_LEN) {
      throw new Error("Invalid ECDH P-256 public key.");
    }
    const clientPub = fromBase64Url(clientPublicKeyB64u, { maxLen: P256_RAW_PUBLIC_KEY_B64U_LEN });
    if (clientPub.length !== P256_RAW_PUBLIC_KEY_BYTES || clientPub[0] !== 0x04) {
      throw new Error("Invalid ECDH P-256 public key.");
    }

    const ecdh = crypto.createECDH("prime256v1");
    ecdh.generateKeys();
    const serverPub = ecdh.getPublicKey(null, "uncompressed");
    const sharedSecret = ecdh.computeSecret(clientPub);
    const salt = crypto.randomBytes(SALT_BYTES);

    const c2sKey = deriveDirectionalKey(sharedSecret, salt, "kaagaz:c2s:v1");
    const s2cKey = deriveDirectionalKey(sharedSecret, salt, "kaagaz:s2c:v1");
    sharedSecret.fill(0);

    const sessionId = crypto.randomUUID();
    const expiresAt = now + this.ttlMs;

    this.sessions.set(sessionId, {
      c2sKey,
      s2cKey,
      expiresAt,
      seenNonces: new Map(),
    });

    return {
      sessionId,
      serverPublicKey: toBase64Url(serverPub),
      salt: toBase64Url(salt),
      expiresAt,
    };
  }

  getSession(sessionId, now = Date.now()) {
    if (typeof sessionId !== "string" || !UUID_V4_RE.test(sessionId)) return null;
    const session = this.sessions.get(sessionId);
    if (!session) return null;
    if (session.expiresAt <= now) {
      this.destroySession(sessionId);
      return null;
    }
    return session;
  }

  destroySession(sessionId) {
    const session = this.sessions.get(sessionId);
    if (!session) return;
    session.c2sKey.fill(0);
    session.s2cKey.fill(0);
    session.seenNonces.clear();
    this.sessions.delete(sessionId);
  }

  openRequest(envelope, purpose = "tts", { maxCiphertextB64uLen } = {}, now = Date.now()) {
    if (!isPlainObject(envelope)) {
      return { ok: false, status: 400, error: "Invalid encrypted envelope." };
    }
    const { sessionId, iv, ciphertext } = envelope;
    const session = this.getSession(sessionId, now);
    if (!session) {
      return { ok: false, status: 401, error: "Session expired or invalid." };
    }

    let payload;
    try {
      const aad = `${sessionId}|${purpose}-req|v1`;
      const plaintext = decryptAesGcm(session.c2sKey, { iv, ciphertext }, aad, { maxCiphertextB64uLen });
      payload = JSON.parse(plaintext.toString("utf8"));
    } catch {
      return { ok: false, status: 400, error: "Failed to decrypt or authenticate request." };
    }

    if (!isPlainObject(payload)) {
      return { ok: false, status: 400, error: "Decrypted payload must be a JSON object." };
    }

    const { ts, nonce } = payload;
    if (typeof ts !== "number" || !Number.isFinite(ts) || Math.abs(now - ts) > this.replayWindowMs) {
      return { ok: false, status: 400, error: "Request timestamp outside allowed window." };
    }
    if (typeof nonce !== "string" || nonce.length < 16 || nonce.length > 64 || !BASE64URL_RE.test(nonce)) {
      return { ok: false, status: 400, error: "Invalid request nonce." };
    }

    // Prune ONLY expired nonces; never evict unexpired nonces (prevents replay flooding).
    for (const [seenNonce, seenAt] of session.seenNonces.entries()) {
      if (now - seenAt > this.replayWindowMs) {
        session.seenNonces.delete(seenNonce);
      }
    }
    if (session.seenNonces.has(nonce)) {
      return { ok: false, status: 409, error: "Replay detected." };
    }
    if (session.seenNonces.size >= MAX_NONCES_PER_SESSION) {
      return { ok: false, status: 429, error: "Too many requests in replay window." };
    }
    session.seenNonces.set(nonce, now);

    return { ok: true, sessionId, payload };
  }

  sealResponse(sessionId, dataBuffer, purpose = "tts", now = Date.now()) {
    const session = this.getSession(sessionId, now);
    if (!session) {
      throw new Error("Session expired or invalid.");
    }
    return encryptAesGcm(session.s2cKey, dataBuffer, `${sessionId}|${purpose}-res|v1`);
  }

  prune(now = Date.now()) {
    for (const [id, session] of this.sessions.entries()) {
      if (session.expiresAt <= now) {
        this.destroySession(id);
      }
    }
  }
}
