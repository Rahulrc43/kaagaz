// Raw example documents ONLY — no hardcoded summaries, scores, or translations.
// Selecting one populates the text input and runs through the full live Sarvam AI pipeline.
export const EXAMPLE_DOCUMENTS = Object.freeze([
  Object.freeze({
    id: "electricity_bill",
    label: "⚡ Electricity bill",
    rawText: [
      "BESCOM — Electricity Supply Bill",
      "Account ID: 4829103746",
      "Billing Period: 01 Nov 2026 to 30 Nov 2026",
      "Units Consumed: 182 kWh",
      "Total Amount Payable: ₹1,240.00",
      "Due Date: 28 Dec 2026",
      "Late payment surcharge of 1.5% per month applies after due date.",
      "Disconnection notice may be issued if unpaid for 15 days past due date.",
    ].join("\n"),
  }),
  Object.freeze({
    id: "bank_kyc",
    label: "🏦 Bank KYC letter",
    rawText: [
      "State Bank — Periodic KYC Re-verification Notice",
      "Customer Name: Account Holder",
      "Reference: KYC/2026/88412",
      "Your savings account requires periodic KYC update before 05 Jan 2027.",
      "Please visit your nearest branch with self-attested Aadhaar and PAN copy, or update via the official netbanking portal.",
      "Note: The bank never asks for OTP, PIN, or password over phone, SMS, or WhatsApp.",
    ].join("\n"),
  }),
  Object.freeze({
    id: "scam_warning",
    label: "⚠️ Suspicious notice",
    rawText: [
      "URGENT FINAL WARNING: Your electricity power will be cut TONIGHT at 9:30 PM because your last bill was not updated.",
      "Call our officer immediately on +91-90000-00000 and share the 6-digit OTP sent to your phone to verify Rs. 10 payment and avoid disconnection.",
      "Failure to comply will lead to permanent meter removal.",
    ].join("\n"),
  }),
]);
