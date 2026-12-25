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
