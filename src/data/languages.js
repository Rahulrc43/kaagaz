export const LANGUAGES = Object.freeze([
  Object.freeze({ code: "hi-IN", label: "Hindi" }),
  Object.freeze({ code: "en-IN", label: "English" }),
  Object.freeze({ code: "kn-IN", label: "Kannada" }),
  Object.freeze({ code: "ta-IN", label: "Tamil" }),
  Object.freeze({ code: "te-IN", label: "Telugu" }),
  Object.freeze({ code: "bn-IN", label: "Bengali" }),
  Object.freeze({ code: "gu-IN", label: "Gujarati" }),
  Object.freeze({ code: "ml-IN", label: "Malayalam" }),
  Object.freeze({ code: "mr-IN", label: "Marathi" }),
  Object.freeze({ code: "od-IN", label: "Odia" }),
  Object.freeze({ code: "pa-IN", label: "Punjabi" }),
]);

export const ALLOWED_LANGUAGE_CODES = new Set(LANGUAGES.map((l) => l.code));

export const DOCUMENT_CATEGORIES = Object.freeze({
  electricity_bill: "Electricity, power, or BESCOM/MSEB/utility energy bill with kWh usage or bill due date.",
  water_or_gas_bill: "Water supply, PNG/LPG gas, or broadband/telecom utility bill.",
  bank_letter: "Bank notice, KYC update request, statement alert, cheque return, or account letter.",
  govt_notice: "Municipal, property tax, traffic challan, court, or government department notice.",
  invoice: "Commercial invoice, receipt, rent bill, or service fee demand.",
  insurance: "Health, life, motor, or general insurance renewal notice or claim letter.",
  suspicious_message: "Phishing, lottery, prize, fake KYC freeze threat, or message asking for OTP/PIN/CVV/password.",
  other: "Any other personal or official document that does not fit the categories above.",
});

export const SEVERITY_LEVELS = Object.freeze([
  "Informational — no action needed",
  "Low — routine notice or distant deadline",
  "Moderate — action or payment needed soon",
  "High — urgent deadline, penalty, or service disconnection risk",
  "Critical — immediate legal, financial, or fraud risk",
]);
