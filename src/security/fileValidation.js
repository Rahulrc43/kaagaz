const FILE_SIGNATURES = Object.freeze([
  Object.freeze({
    mimeType: "application/pdf",
    ext: ".pdf",
    matches: (buf) =>
      buf.length >= 5 &&
      buf[0] === 0x25 && // %
      buf[1] === 0x50 && // P
      buf[2] === 0x44 && // D
      buf[3] === 0x46 && // F
      buf[4] === 0x2d,   // -
  }),
  Object.freeze({
    mimeType: "image/png",
    ext: ".png",
    matches: (buf) =>
      buf.length >= 8 &&
      buf[0] === 0x89 &&
      buf[1] === 0x50 &&
      buf[2] === 0x4e &&
      buf[3] === 0x47 &&
      buf[4] === 0x0d &&
      buf[5] === 0x0a &&
      buf[6] === 0x1a &&
      buf[7] === 0x0a,
  }),
  Object.freeze({
    mimeType: "image/jpeg",
    ext: ".jpg",
    matches: (buf) =>
      buf.length >= 3 &&
      buf[0] === 0xff &&
      buf[1] === 0xd8 &&
      buf[2] === 0xff,
  }),
  Object.freeze({
    mimeType: "image/tiff",
    ext: ".tiff",
    matches: (buf) =>
      buf.length >= 4 &&
      ((buf[0] === 0x49 && buf[1] === 0x49 && buf[2] === 0x2a && buf[3] === 0x00) ||
        (buf[0] === 0x4d && buf[1] === 0x4d && buf[2] === 0x00 && buf[3] === 0x2a)),
  }),
]);

export function sanitizeFilename(name, fallbackExt) {
  const base = typeof name === "string" ? name.replaceAll("\\", "/").split("/").pop() : "";
  const cleaned = base.replace(/[^A-Za-z0-9._-]/g, "_").replace(/^\.+/, "").slice(0, 64);
  if (!cleaned) return `document${fallbackExt}`;
  return cleaned.toLowerCase().endsWith(fallbackExt) ? cleaned : `${cleaned}${fallbackExt}`;
}

export function validateUploadedDocument({ dataBase64, filename, maxBytes }) {
  if (typeof dataBase64 !== "string" || dataBase64.length === 0) {
    return { ok: false, error: "Uploaded file data is missing." };
  }

  // Enforce encoded length limit BEFORE regex scan or Buffer allocation (prevents OOM DoS).
  const maxEncodedLen = Math.ceil((maxBytes * 4) / 3) + 16;
  if (dataBase64.length > maxEncodedLen) {
    return {
      ok: false,
      error: `File exceeds the maximum size limit of ${Math.round(maxBytes / (1024 * 1024))} MB.`,
    };
  }

  if (!/^[A-Za-z0-9+/=_-]+$/.test(dataBase64)) {
    return { ok: false, error: "Invalid file encoding." };
  }

  const normalized = dataBase64.replace(/-/g, "+").replace(/_/g, "/");
  const buffer = Buffer.from(normalized, "base64");

  if (buffer.length === 0) {
    return { ok: false, error: "Uploaded file is empty." };
  }
  if (buffer.length > maxBytes) {
    return {
      ok: false,
      error: `File exceeds the maximum size limit of ${Math.round(maxBytes / (1024 * 1024))} MB.`,
    };
  }

  const detected = FILE_SIGNATURES.find((sig) => sig.matches(buffer));
  if (!detected) {
    return {
      ok: false,
      error: "Unsupported or invalid file content. Only real PDF, PNG, JPEG, and TIFF files are accepted.",
    };
  }

  return {
    ok: true,
    buffer,
    mimeType: detected.mimeType,
    filename: sanitizeFilename(filename, detected.ext),
  };
}

const AUDIO_SIGNATURES = Object.freeze([
  Object.freeze({
    mimeType: "audio/webm",
    ext: ".webm",
    matches: (buf) =>
      buf.length >= 4 &&
      buf[0] === 0x1a &&
      buf[1] === 0x45 &&
      buf[2] === 0xdf &&
      buf[3] === 0xa3,
  }),
  Object.freeze({
    mimeType: "audio/ogg",
    ext: ".ogg",
    matches: (buf) =>
      buf.length >= 4 &&
      buf[0] === 0x4f && // O
      buf[1] === 0x67 && // g
      buf[2] === 0x67 && // g
      buf[3] === 0x53,   // S
  }),
  Object.freeze({
    mimeType: "audio/wav",
    ext: ".wav",
    matches: (buf) =>
      buf.length >= 12 &&
      buf[0] === 0x52 && buf[1] === 0x49 && buf[2] === 0x46 && buf[3] === 0x46 && // RIFF
      buf[8] === 0x57 && buf[9] === 0x41 && buf[10] === 0x56 && buf[11] === 0x45, // WAVE
  }),
  Object.freeze({
    mimeType: "audio/mp4",
    ext: ".m4a",
    matches: (buf) =>
      buf.length >= 8 &&
      buf[4] === 0x66 && // f
      buf[5] === 0x74 && // t
      buf[6] === 0x79 && // y
      buf[7] === 0x70,   // p
  }),
  Object.freeze({
    mimeType: "audio/mpeg",
    ext: ".mp3",
    matches: (buf) =>
      (buf.length >= 3 && buf[0] === 0x49 && buf[1] === 0x44 && buf[2] === 0x33) || // ID3
      (buf.length >= 2 && buf[0] === 0xff && (buf[1] & 0xe0) === 0xe0), // MPEG frame sync
  }),
]);

export function validateUploadedAudio({ dataBase64, maxBytes = 2 * 1024 * 1024 }) {
  if (typeof dataBase64 !== "string" || dataBase64.length === 0) {
    return { ok: false, error: "Recorded audio data is missing." };
  }

  const maxEncodedLen = Math.ceil((maxBytes * 4) / 3) + 16;
  if (dataBase64.length > maxEncodedLen) {
    return { ok: false, error: "Voice clip is too long. Please keep it under 30 seconds." };
  }

  if (!/^[A-Za-z0-9+/=_-]+$/.test(dataBase64)) {
    return { ok: false, error: "Invalid audio encoding." };
  }

  const normalized = dataBase64.replace(/-/g, "+").replace(/_/g, "/");
  const buffer = Buffer.from(normalized, "base64");

  if (buffer.length < 16) {
    return { ok: false, error: "Voice clip is too short. Please try speaking again." };
  }
  if (buffer.length > maxBytes) {
    return { ok: false, error: "Voice clip exceeds the 2 MB limit." };
  }

  const detected = AUDIO_SIGNATURES.find((sig) => sig.matches(buffer));
  if (!detected) {
    return {
      ok: false,
      error: "Unsupported audio format. Please record using the mic or type your question.",
    };
  }

  return {
    ok: true,
    buffer,
    mimeType: detected.mimeType,
    filename: `question${detected.ext}`,
  };
}
