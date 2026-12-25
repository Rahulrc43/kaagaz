import { EncryptedChannel } from "./crypto.js";

const PRIMARY_LANG_CODES = new Set(["hi-IN", "en-IN", "kn-IN", "ta-IN", "te-IN"]);

const channel = new EncryptedChannel();
const state = {
  languages: [],
  examples: [],
  models: {},
  docIndex: 0,
  langIndex: 0,
  analysisCache: new Map(),
  localizedCache: new Map(),
  audioCache: new Map(),
  audio: null,
  progressTimer: null,
  toastTimer: null,
};

const byId = (id) => document.getElementById(id);

function formatSeconds(sec) {
  if (!Number.isFinite(sec) || sec < 0) return "0:00";
  const m = Math.floor(sec / 60);
  const s = Math.floor(sec % 60);
  return `${m}:${String(s).padStart(2, "0")}`;
}

function showToast(message) {
  const el = byId("toast");
  clearTimeout(state.toastTimer);
  el.textContent = message;
  el.hidden = false;
  state.toastTimer = setTimeout(() => {
    el.hidden = true;
  }, 2600);
}

function setE2eeBadge(text, variant = "") {
  const el = byId("e2eeBadge");
  el.textContent = text;
  el.className = variant ? `e2ee-pill ${variant}` : "e2ee-pill";
}

function stopPlayback() {
  clearInterval(state.progressTimer);
  state.progressTimer = null;
  if (state.audio) {
    state.audio.pause();
    state.audio.currentTime = 0;
  }
  byId("wave").classList.remove("on");
  byId("progressFill").style.width = "0%";
  byId("timeLabel").textContent = "0:00";
  const playBtn = byId("play");
  playBtn.disabled = false;
  playBtn.textContent = "▶ Play";
}

function startProgressTracker(audio) {
  clearInterval(state.progressTimer);
  state.progressTimer = setInterval(() => {
    const dur = audio.duration;
    const cur = audio.currentTime;
    if (Number.isFinite(dur) && dur > 0) {
      byId("progressFill").style.width = `${Math.min(100, (cur / dur) * 100)}%`;
      byId("timeLabel").textContent = `${formatSeconds(cur)} / ${formatSeconds(dur)}`;
    } else {
      byId("timeLabel").textContent = formatSeconds(cur);
    }
  }, 120);
}

function renderStages(stages) {
  const strip = byId("stageStrip");
  strip.replaceChildren();
  stages.forEach((s) => {
    const chip = document.createElement("span");
    chip.className = `stage-chip ${s.status}`;
    const ms = s.durationMs > 0 ? ` ${s.durationMs}ms` : "";
    chip.textContent = `${s.label}${ms}`;
    strip.appendChild(chip);
  });
}

function renderButtons(containerId, items, activeIndex, onSelect, { isTablist = false } = {}) {
  const container = byId(containerId);
  container.replaceChildren();
  items.forEach((label, index) => {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.textContent = label;
    btn.setAttribute("aria-pressed", String(index === activeIndex));
    if (isTablist) {
      btn.setAttribute("role", "tab");
      btn.setAttribute("aria-selected", String(index === activeIndex));
    }
    btn.addEventListener("click", () => {
      onSelect(index);
      stopPlayback();
      renderDemo();
      container.children[index]?.focus();
    });
    btn.addEventListener("keydown", (e) => {
      if (e.key !== "ArrowRight" && e.key !== "ArrowLeft") return;
      e.preventDefault();
      const dir = e.key === "ArrowRight" ? 1 : -1;
      const next = (index + dir + items.length) % items.length;
      onSelect(next);
      stopPlayback();
      renderDemo();
      container.children[next]?.focus();
    });
    container.appendChild(btn);
  });
}

function renderDemo() {
  if (!state.examples.length || !state.languages.length) return;
  const example = state.examples[state.docIndex];
  const lang = state.languages[state.langIndex];

  renderButtons("tabs", state.examples.map((e) => e.label), state.docIndex, (i) => {
    state.docIndex = i;
  }, { isTablist: true });
  renderButtons("langs", state.languages.map((l) => l.label), state.langIndex, (i) => {
    state.langIndex = i;
  });

  byId("doc").textContent = example.rawText;
  byId("label").textContent = `${lang.label} · Live Sarvam AI`;

  const analysis = state.analysisCache.get(example.id);
  const localized = state.localizedCache.get(`${example.id}:${lang.code}`);
  const outEl = byId("out");
  const riskPill = byId("riskPill");
  const draftBox = byId("draftBox");
  const quickActions = byId("quickActions");
  const icsBtn = byId("downloadIcsBtn");
  const scamBtn = byId("copyScamBtn");
  outEl.replaceChildren();

  if (analysis && localized) {
    const scamPct = Math.round(analysis.assessment.scamRiskProbability * 100);
    const otpPct = Math.round(analysis.assessment.asksForSecretsProbability * 100);
    const urgentPct = Math.round(analysis.assessment.urgentProbability * 100);
    const isHighRisk = scamPct >= 50 || otpPct >= 40;

    riskPill.hidden = false;
    if (isHighRisk) {
      riskPill.className = "risk-box danger";
      riskPill.textContent = `⚠ SCAM ALERT · Scam ${scamPct}% · OTP Risk ${otpPct}% · Helpline 1930`;
    } else if (urgentPct >= 60) {
      riskPill.className = "risk-box warn";
      riskPill.textContent = `⏰ ${analysis.assessment.category.value.replaceAll("_", " ")} · Urgent ${urgentPct}% · Scam ${scamPct}%`;
    } else {
      riskPill.className = "risk-box";
      riskPill.textContent = `✓ ${analysis.assessment.category.value.replaceAll("_", " ")} · Urgent ${urgentPct}% · Scam ${scamPct}%`;
    }

    localized.summary.forEach((line) => {
      const li = document.createElement("li");
      li.textContent = line;
      outEl.appendChild(li);
    });
    if (analysis.base.reminderDate) {
      const li = document.createElement("li");
      li.textContent = `⏰ Reminder date: ${analysis.base.reminderDate}`;
      outEl.appendChild(li);
    }

    const canIcs = Boolean(analysis.base.dueDate && /^\d{4}-\d{2}-\d{2}$/.test(analysis.base.dueDate));
    byId("secondOpinionBtn").hidden = false;
    icsBtn.hidden = !canIcs;
    scamBtn.hidden = !isHighRisk;
    quickActions.hidden = false;
    byId("reviewBox").hidden = true;

    if (localized.replyDraft) {
      draftBox.hidden = false;
      byId("draftText").textContent = localized.replyDraft;
    } else {
      draftBox.hidden = true;
    }

    renderStages([
      { label: "Prism", status: "ok", durationMs: analysis.stages.find((s) => s.stage === "prism_decisions")?.durationMs || 0 },
      { label: "105B", status: "ok", durationMs: analysis.stages.find((s) => s.stage === "sarvam_105b")?.durationMs || 0 },
      { label: "Mayura", status: lang.code === "en-IN" ? "skipped" : "ok", durationMs: 0 },
      { label: "Bulbul", status: state.audioCache.has(`${example.id}:${lang.code}`) ? "ok" : "skipped", durationMs: 0 },
    ]);

    byId("note").textContent = `Live encrypted result · ${state.models.prism} + ${state.models.chat} + ${state.models.translate} + ${state.models.tts}`;
  } else {
    riskPill.hidden = true;
    draftBox.hidden = true;
    quickActions.hidden = true;
    byId("reviewBox").hidden = true;
    renderStages([
      { label: "Prism", status: "skipped", durationMs: 0 },
      { label: "105B", status: "skipped", durationMs: 0 },
      { label: "Mayura", status: "skipped", durationMs: 0 },
      { label: "Bulbul", status: "skipped", durationMs: 0 },
    ]);
    const li = document.createElement("li");
    li.textContent = "Click Play to analyze this sample live, score scam risk, draft a reply, and hear it spoken aloud.";
    outEl.appendChild(li);
    byId("note").textContent = "Powered by live Sarvam AI pipeline over an ECDH P-256 + AES-256-GCM encrypted channel.";
  }
}

async function ensureLocalized(example, lang) {
  let analysis = state.analysisCache.get(example.id);
  const locKey = `${example.id}:${lang.code}`;

  if (!analysis) {
    analysis = await channel.analyzeDocument({
      text: example.rawText,
      targetLanguage: lang.code,
    });
    state.analysisCache.set(example.id, analysis);
    state.localizedCache.set(locKey, analysis.localized);
    state.localizedCache.set(`${example.id}:en-IN`, {
      languageCode: "en-IN",
      title: analysis.base.title,
      summary: analysis.base.summary,
      replyDraft: analysis.base.replyDraft,
      spokenSummary: analysis.base.spokenSummary,
    });
    return { analysis, localized: analysis.localized };
  }

  let localized = state.localizedCache.get(locKey);
  if (!localized) {
    localized = await channel.translateSummary({
      title: analysis.base.title,
      summary: analysis.base.summary,
      replyDraft: analysis.base.replyDraft,
      spokenSummary: analysis.base.spokenSummary,
      targetLanguage: lang.code,
    });
    state.localizedCache.set(locKey, localized);
  }
  return { analysis, localized };
}

async function handlePlay() {
  if (byId("wave").classList.contains("on")) {
    stopPlayback();
    return;
  }

  const example = state.examples[state.docIndex];
  const lang = state.languages[state.langIndex];
  if (!example || !lang) return;

  const playBtn = byId("play");
  playBtn.disabled = true;
  playBtn.textContent = "⏳ Thinking…";
  byId("note").textContent = `Running live Sarvam AI pipeline in ${lang.label}…`;
  renderStages([
    { label: "Prism", status: "running", durationMs: 0 },
    { label: "105B", status: "running", durationMs: 0 },
    { label: "Mayura", status: lang.code === "en-IN" ? "skipped" : "running", durationMs: 0 },
    { label: "Bulbul", status: "running", durationMs: 0 },
  ]);

  try {
    const { localized } = await ensureLocalized(example, lang);

    const audioKey = `${example.id}:${lang.code}`;
    let url = state.audioCache.get(audioKey);
    if (!url) {
      playBtn.textContent = "⏳ Speaking…";
      const blob = await channel.synthesizeSpeech({
        text: localized.spokenSummary,
        language_code: lang.code,
      });
      url = URL.createObjectURL(blob);
      state.audioCache.set(audioKey, url);
    }

    renderDemo();
    state.audio = new Audio(url);
    state.audio.onended = stopPlayback;
    state.audio.onerror = stopPlayback;
    byId("wave").classList.add("on");
    playBtn.disabled = false;
    playBtn.textContent = "⏸ Pause";
    startProgressTracker(state.audio);
    await state.audio.play();
  } catch (err) {
    stopPlayback();
    setE2eeBadge("⚠ Error", "err");
    byId("note").textContent = err instanceof Error ? err.message : "Could not run live voice demo.";
  }
}

function downloadIcsFile({ title, amount, dueDate, summary }) {
  const esc = (s) =>
    String(s || "")
      .replaceAll("\\", "\\\\")
      .replaceAll("\n", "\\n")
      .replaceAll(";", "\\;")
      .replaceAll(",", "\\,");
  const d = new Date(`${dueDate}T00:00:00Z`);
  const next = new Date(d.getTime() + 86_400_000);
  const fmt = (x) => x.toISOString().slice(0, 10).replaceAll("-", "");
  const stamp = new Date().toISOString().replace(/[-:]/g, "").replace(/\.\d{3}Z$/, "Z");
  const fullTitle = amount ? `${title} (${amount})` : title;
  const ics = [
    "BEGIN:VCALENDAR",
    "VERSION:2.0",
    "PRODID:-//Kaagaz//Bill Reminder//EN",
    "BEGIN:VEVENT",
    `UID:${crypto.randomUUID()}@kaagaz.local`,
    `DTSTAMP:${stamp}`,
    `DTSTART;VALUE=DATE:${fmt(d)}`,
    `DTEND;VALUE=DATE:${fmt(next)}`,
    `SUMMARY:${esc(`Due: ${fullTitle}`)}`,
    `DESCRIPTION:${esc((summary || []).join("\n"))}`,
    "BEGIN:VALARM",
    "ACTION:DISPLAY",
    `DESCRIPTION:${esc(`Reminder: ${fullTitle} is due tomorrow!`)}`,
    "TRIGGER:-P1D",
    "END:VALARM",
    "END:VEVENT",
    "END:VCALENDAR",
  ].join("\r\n");

  const url = URL.createObjectURL(new Blob([ics], { type: "text/calendar;charset=utf-8" }));
  const a = document.createElement("a");
  a.href = url;
  a.download = "kaagaz-reminder.ics";
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
  showToast("Calendar .ics downloaded ✓");
}

async function init() {
  const mq = byId("mq");
  mq.textContent = mq.textContent.repeat(8);
  byId("play").addEventListener("click", handlePlay);
  byId("copyDraftBtn").addEventListener("click", async () => {
    const text = byId("draftText").textContent;
    if (!text) return;
    await navigator.clipboard.writeText(text);
    showToast("Reply draft copied ✓");
  });
  byId("secondOpinionBtn").addEventListener("click", async () => {
    const example = state.examples[state.docIndex];
    const lang = state.languages[state.langIndex];
    const analysis = example ? state.analysisCache.get(example.id) : null;
    if (!analysis || !lang) return;
    const btn = byId("secondOpinionBtn");
    btn.disabled = true;
    showToast(`Asking Token Factory (${state.models.tokenFactory || "gemma4"})…`);
    try {
      const res = await channel.secondOpinion({
        documentText: analysis.extractedText,
        assessment: analysis.assessment,
        targetLanguage: lang.code,
      });
      byId("reviewTitle").textContent = `🔍 Second Opinion (Token Factory · ${res.model})`;
      byId("reviewText").textContent = res.review;
      byId("reviewBox").hidden = false;
      showToast("Second opinion ready ✓");
    } catch (err) {
      showToast(err instanceof Error ? err.message : "Could not run second opinion.");
    } finally {
      btn.disabled = false;
    }
  });
  byId("downloadIcsBtn").addEventListener("click", () => {
    const example = state.examples[state.docIndex];
    const analysis = example ? state.analysisCache.get(example.id) : null;
    if (!analysis?.base?.dueDate) return;
    downloadIcsFile(analysis.base);
  });
  byId("copyScamBtn").addEventListener("click", async () => {
    const example = state.examples[state.docIndex];
    const analysis = example ? state.analysisCache.get(example.id) : null;
    if (!analysis) return;
    const scamPct = Math.round(analysis.assessment.scamRiskProbability * 100);
    const otpPct = Math.round(analysis.assessment.asksForSecretsProbability * 100);
    const warning = `🚨 SCAM WARNING: "${analysis.base.title}" flagged (${scamPct}% scam risk, ${otpPct}% OTP risk). Never share OTP, PIN, CVV, or call unknown numbers. India Cybercrime Helpline: 1930 / https://cybercrime.gov.in`;
    await navigator.clipboard.writeText(warning);
    showToast("Family scam warning copied ✓");
  });

  document.querySelectorAll(".tone-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const example = state.examples[state.docIndex];
      const lang = state.languages[state.langIndex];
      const analysis = example ? state.analysisCache.get(example.id) : null;
      if (!analysis || !lang) return;

      const tone = btn.dataset.tone;
      document.querySelectorAll(".tone-btn").forEach((b) => b.setAttribute("aria-pressed", String(b === btn)));
      btn.disabled = true;
      showToast(`Rewriting in ${tone} tone…`);
      try {
        const res = await channel.rewriteReply({
          documentText: analysis.extractedText,
          tone,
          targetLanguage: lang.code,
        });
        byId("draftText").textContent = res.draft;
        const locKey = `${example.id}:${lang.code}`;
        const loc = state.localizedCache.get(locKey);
        if (loc) loc.replyDraft = res.draft;
        showToast(`${tone} reply ready ✓`);
      } catch (err) {
        showToast(err instanceof Error ? err.message : "Could not rewrite draft.");
      } finally {
        btn.disabled = false;
      }
    });
  });

  try {
    const [cfgRes] = await Promise.all([fetch("/api/config"), channel.ensureSession()]);
    if (!cfgRes.ok) throw new Error("Could not load demo configuration.");
    const cfg = await cfgRes.json();

    state.languages = cfg.languages.filter((l) => PRIMARY_LANG_CODES.has(l.code));
    state.examples = cfg.examples;
    state.models = cfg.models;
    setE2eeBadge("🔒 Encrypted", "ok");
    renderDemo();
  } catch (err) {
    setE2eeBadge("⚠ Offline", "err");
    byId("note").textContent = err instanceof Error ? err.message : "Could not connect to server.";
  }
}

init();
