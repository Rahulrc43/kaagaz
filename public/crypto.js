const encoder = new TextEncoder();
const decoder = new TextDecoder();

export function bytesToBase64Url(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const chunkSize = 0x8000;
  let binary = "";
  for (let i = 0; i < arr.length; i += chunkSize) {
    binary += String.fromCharCode(...arr.subarray(i, i + chunkSize));
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function base64UrlToBytes(b64u) {
  const padded = b64u.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (b64u.length % 4)) % 4);
  const binary = atob(padded);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

async function deriveDirectionalKey(hkdfKey, salt, info, usages) {
  return crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt, info: encoder.encode(info) },
    hkdfKey,
    { name: "AES-GCM", length: 256 },
    false,
    usages
  );
}

export class EncryptedChannel {
  constructor() {
    this.sessionId = null;
    this.c2sKey = null;
    this.s2cKey = null;
    this.expiresAt = 0;
  }

  isReady() {
    return Boolean(this.sessionId && this.c2sKey && this.s2cKey && Date.now() < this.expiresAt - 10_000);
  }

  async ensureSession() {
    if (this.isReady()) return;

    const keyPair = await crypto.subtle.generateKey(
      { name: "ECDH", namedCurve: "P-256" },
      true,
      ["deriveBits"]
    );
    const rawClientPub = await crypto.subtle.exportKey("raw", keyPair.publicKey);

    const res = await fetch("/api/crypto/handshake", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ clientPublicKey: bytesToBase64Url(rawClientPub) }),
    });
    if (!res.ok) {
      throw new Error("Secure handshake failed.");
    }

    const { sessionId, serverPublicKey, salt, expiresAt } = await res.json();
    const serverKey = await crypto.subtle.importKey(
      "raw",
      base64UrlToBytes(serverPublicKey),
      { name: "ECDH", namedCurve: "P-256" },
      false,
      []
    );

    const sharedBits = await crypto.subtle.deriveBits(
      { name: "ECDH", public: serverKey },
      keyPair.privateKey,
      256
    );
    const hkdfKey = await crypto.subtle.importKey("raw", sharedBits, "HKDF", false, ["deriveKey"]);
    const saltBytes = base64UrlToBytes(salt);

    this.c2sKey = await deriveDirectionalKey(hkdfKey, saltBytes, "kaagaz:c2s:v1", ["encrypt"]);
    this.s2cKey = await deriveDirectionalKey(hkdfKey, saltBytes, "kaagaz:s2c:v1", ["decrypt"]);
    this.sessionId = sessionId;
    this.expiresAt = expiresAt;
  }

  async postEncrypted(path, purpose, payload) {
    for (let attempt = 0; attempt < 2; attempt += 1) {
      await this.ensureSession();

      const nonce = bytesToBase64Url(crypto.getRandomValues(new Uint8Array(16)));
      const payloadBytes = encoder.encode(JSON.stringify({ ...payload, ts: Date.now(), nonce }));
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const reqAad = encoder.encode(`${this.sessionId}|${purpose}-req|v1`);

      const encryptedReq = await crypto.subtle.encrypt(
        { name: "AES-GCM", iv, additionalData: reqAad, tagLength: 128 },
        this.c2sKey,
        payloadBytes
      );

      const res = await fetch(path, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          sessionId: this.sessionId,
          iv: bytesToBase64Url(iv),
          ciphertext: bytesToBase64Url(encryptedReq),
        }),
      });

      if (res.status === 401 && attempt === 0) {
        this.sessionId = null;
        continue;
      }

      if (!res.ok) {
        const errBody = await res.json().catch(() => ({}));
        throw new Error(errBody.error || "Encrypted request failed.");
      }

      const envelope = await res.json();
      const resAad = encoder.encode(`${this.sessionId}|${purpose}-res|v1`);
      const decrypted = await crypto.subtle.decrypt(
        {
          name: "AES-GCM",
          iv: base64UrlToBytes(envelope.iv),
          additionalData: resAad,
          tagLength: 128,
        },
        this.s2cKey,
        base64UrlToBytes(envelope.ciphertext)
      );

      return { data: decrypted, contentType: envelope.contentType || "application/json" };
    }

    throw new Error("Could not establish a secure session.");
  }

  async analyzeDocument(payload) {
    const { data } = await this.postEncrypted("/api/pipeline/analyze", "analyze", payload);
    return JSON.parse(decoder.decode(data));
  }

  async translateSummary(payload) {
    const { data } = await this.postEncrypted("/api/translate", "translate", payload);
    return JSON.parse(decoder.decode(data));
  }

  async rewriteReply(payload) {
    const { data } = await this.postEncrypted("/api/reply/rewrite", "rewrite", payload);
    return JSON.parse(decoder.decode(data));
  }

  async secondOpinion(payload) {
    const { data } = await this.postEncrypted("/api/review", "review", payload);
    return JSON.parse(decoder.decode(data));
  }

  async askVoiceAgent(payload) {
    const { data } = await this.postEncrypted("/api/agent/ask", "agent", payload);
    return JSON.parse(decoder.decode(data));
  }

  async synthesizeSpeech({ text, language_code }) {
    const { data, contentType } = await this.postEncrypted("/api/tts", "tts", { text, language_code });
    return new Blob([data], { type: contentType || "audio/mpeg" });
  }
}
