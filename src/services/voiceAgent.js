const E164_PHONE_RE = /^\+[1-9]\d{7,14}$/;

export function isValidE164Phone(phone) {
  return typeof phone === "string" && E164_PHONE_RE.test(phone.trim());
}

/**
 * Env-gated outbound reminder call adapter for Sarvam Voice Agents (Samvaad).
 * Requires a Samvaad agent + telephony number configured in the Sarvam dashboard.
 */
export class VoiceAgentService {
  constructor(voiceAgentConfig = {}) {
    this.callUrl = voiceAgentConfig.callUrl || null;
    this.apiKey = voiceAgentConfig.apiKey || null;
    this.agentId = voiceAgentConfig.agentId || null;
  }

  isConfigured() {
    if (!this.callUrl || !this.apiKey || !this.agentId) return false;
    try {
      const parsed = new URL(this.callUrl);
      return parsed.protocol === "https:";
    } catch {
      return false;
    }
  }

  redact(err) {
    let msg = err instanceof Error ? err.message : "Voice agent call error";
    if (this.apiKey) msg = msg.replaceAll(this.apiKey, "[REDACTED]");
    return msg;
  }

  async triggerReminderCall({ phoneNumber, title, amount, dueDate, languageCode }) {
    if (!this.isConfigured()) {
      return { placed: false, reason: "not_configured" };
    }
    if (!isValidE164Phone(phoneNumber)) {
      return { placed: false, reason: "invalid_phone" };
    }

    const res = await fetch(this.callUrl, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "api-subscription-key": this.apiKey,
      },
      body: JSON.stringify({
        agent_id: this.agentId,
        to_number: phoneNumber.trim(),
        variables: {
          title: String(title || "Bill").slice(0, 120),
          amount: amount ? String(amount).slice(0, 60) : "",
          due_date: String(dueDate || "").slice(0, 40),
          language: String(languageCode || "hi-IN").slice(0, 16),
        },
      }),
      signal: AbortSignal.timeout(15_000),
    });

    if (!res.ok) {
      throw new Error(`Voice agent outbound call failed with HTTP ${res.status}`);
    }
    const data = await res.json().catch(() => ({}));
    return {
      placed: true,
      callId: data?.call_id || data?.id || null,
    };
  }
}
