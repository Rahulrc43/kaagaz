async function runStage(stages, name, model, fn) {
  const start = Date.now();
  const result = await fn();
  stages.push({
    stage: name,
    model,
    status: "ok",
    durationMs: Date.now() - start,
  });
  return result;
}

export class KaagazPipeline {
  constructor({ sarvam, config }) {
    this.sarvam = sarvam;
    this.config = config;
  }

  async translateBundle({ title, summary, replyDraft, spokenSummary, targetLanguage }) {
    if (targetLanguage === "en-IN") {
      return {
        languageCode: "en-IN",
        title,
        summary,
        replyDraft,
        spokenSummary,
      };
    }

    // Translate all fields in parallel with Mayura / Sarvam Translate.
    const [tTitle, tSummary, tReply, tSpoken] = await Promise.all([
      this.sarvam.translateText({ text: title, sourceLanguage: "en-IN", targetLanguage }),
      Promise.all(
        summary.map((line) =>
          this.sarvam.translateText({ text: line, sourceLanguage: "en-IN", targetLanguage })
        )
      ),
      replyDraft
        ? this.sarvam.translateText({ text: replyDraft, sourceLanguage: "en-IN", targetLanguage })
        : Promise.resolve(""),
      this.sarvam.translateText({ text: spokenSummary, sourceLanguage: "en-IN", targetLanguage }),
    ]);

    return {
      languageCode: targetLanguage,
      title: tTitle,
      summary: tSummary,
      replyDraft: tReply,
      spokenSummary: tSpoken,
    };
  }

  async analyze({ file, text, targetLanguage, ocrLanguage = "indic", simpleMode = false }) {
    const stages = [];
    let extractedText;
    let source = "text";
    let truncated = false;

    if (file) {
      source = "document_ai";
      const parsed = await runStage(stages, "document_ai", this.config.docAiModel, () =>
        this.sarvam.parseDocument({
          buffer: file.buffer,
          filename: file.filename,
          mimeType: file.mimeType,
          languageCode: ocrLanguage,
        })
      );
      extractedText = parsed.text;
      truncated = parsed.truncated;
    } else {
      const check = this.sarvam.validateDocumentText(text);
      if (!check.ok) {
        const err = new Error(check.error);
        err.statusCode = 400;
        throw err;
      }
      extractedText = check.text;
      stages.push({ stage: "document_ai", model: "skipped (text input)", status: "skipped", durationMs: 0 });
    }

    // Stage 2: Sarvam Prism calibrated risk/urgency/category decisions
    const assessment = await runStage(stages, "prism_decisions", this.config.prismModel, () =>
      this.sarvam.assessDocument(extractedText)
    );

    // Stage 3: Sarvam 105B structured summary & editable reply draft
    const analysisEn = await runStage(stages, "sarvam_105b", this.config.chatModel, () =>
      this.sarvam.summarizeDocument(extractedText, assessment, { simpleMode })
    );

    // Stage 4: Mayura / Sarvam Translate into the requested target language
    const localized =
      targetLanguage === "en-IN"
        ? (() => {
            stages.push({ stage: "translate", model: "skipped (en-IN)", status: "skipped", durationMs: 0 });
            return {
              languageCode: "en-IN",
              title: analysisEn.title,
              summary: analysisEn.summary,
              replyDraft: analysisEn.replyDraft,
              spokenSummary: analysisEn.spokenSummary,
            };
          })()
        : await runStage(stages, "translate", this.config.translateModel, () =>
            this.translateBundle({ ...analysisEn, targetLanguage })
          );

    return {
      source,
      truncated,
      extractedText,
      assessment,
      base: {
        languageCode: "en-IN",
        title: analysisEn.title,
        amount: analysisEn.amount,
        dueDate: analysisEn.dueDate,
        reminderDate: analysisEn.reminderDate,
        summary: analysisEn.summary,
        replyDraft: analysisEn.replyDraft,
        spokenSummary: analysisEn.spokenSummary,
      },
      localized,
      stages,
    };
  }
}
