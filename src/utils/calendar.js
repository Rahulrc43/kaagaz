import crypto from "node:crypto";
import { parseDueDate } from "./dates.js";

function escapeIcsText(value) {
  const escaped = String(value ?? "")
    .replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g, "")
    .replaceAll("\\", "\\\\")
    .replaceAll("\r\n", "\\n")
    .replaceAll("\n", "\\n")
    .replaceAll("\r", "\\n")
    .replaceAll(";", "\\;")
    .replaceAll(",", "\\,");

  let sliced = escaped.slice(0, 600);
  // Avoid leaving a dangling escape backslash at the truncation boundary.
  const trailing = sliced.match(/\\+$/);
  if (trailing && trailing[0].length % 2 === 1) {
    sliced = sliced.slice(0, -1);
  }
  return sliced;
}

function formatIcsDate(date) {
  const y = date.getUTCFullYear();
  const m = String(date.getUTCMonth() + 1).padStart(2, "0");
  const d = String(date.getUTCDate()).padStart(2, "0");
  return `${y}${m}${d}`;
}

function formatIcsTimestamp(date) {
  return date.toISOString().replace(/[-:]/g, "").replace(/\.\d{3}Z$/, "Z");
}

/**
 * Generates an RFC 5545 .ics all-day calendar reminder with a 1-day-prior VALARM.
 */
export function generateBillReminderIcs({ title, amount, dueDate, summary = [], now = new Date() }) {
  const due = dueDate instanceof Date ? dueDate : parseDueDate(dueDate);
  if (!due) {
    throw new Error("A valid due date is required to create a calendar reminder.");
  }

  const nextDay = new Date(due.getTime() + 24 * 60 * 60 * 1000);
  const summaryTitle = amount ? `${title} (${amount})` : title;
  const descriptionParts = [];
  if (amount) descriptionParts.push(`Amount: ${amount}`);
  if (Array.isArray(summary) && summary.length) descriptionParts.push(...summary);
  descriptionParts.push("Created by Kaagaz — never share OTP, PIN, CVV, or bank password.");

  const lines = [
    "BEGIN:VCALENDAR",
    "VERSION:2.0",
    "PRODID:-//Kaagaz//Bill Reminder//EN",
    "CALSCALE:GREGORIAN",
    "METHOD:PUBLISH",
    "BEGIN:VEVENT",
    `UID:${crypto.randomUUID()}@kaagaz.local`,
    `DTSTAMP:${formatIcsTimestamp(now)}`,
    `DTSTART;VALUE=DATE:${formatIcsDate(due)}`,
    `DTEND;VALUE=DATE:${formatIcsDate(nextDay)}`,
    `SUMMARY:${escapeIcsText(`Due: ${summaryTitle}`)}`,
    `DESCRIPTION:${escapeIcsText(descriptionParts.join("\n"))}`,
    "BEGIN:VALARM",
    "ACTION:DISPLAY",
    `DESCRIPTION:${escapeIcsText(`Reminder: ${summaryTitle} is due tomorrow!`)}`,
    "TRIGGER:-P1D",
    "END:VALARM",
    "END:VEVENT",
    "END:VCALENDAR",
  ];

  return Buffer.from(`${lines.join("\r\n")}\r\n`, "utf8");
}
