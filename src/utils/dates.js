const MONTH_INDEX = Object.freeze({
  jan: 0, january: 0,
  feb: 1, february: 1,
  mar: 2, march: 2,
  apr: 3, april: 3,
  may: 4,
  jun: 5, june: 5,
  jul: 6, july: 6,
  aug: 7, august: 7,
  sep: 8, sept: 8, september: 8,
  oct: 9, october: 9,
  nov: 10, november: 10,
  dec: 11, december: 11,
});

function toUtcDateOnly(date) {
  return new Date(Date.UTC(date.getUTCFullYear(), date.getUTCMonth(), date.getUTCDate()));
}

export function formatIsoDate(date) {
  return date.toISOString().slice(0, 10);
}

export function parseDueDate(raw) {
  if (typeof raw !== "string") return null;
  const text = raw.trim();
  if (!text) return null;

  // YYYY-MM-DD
  let m = text.match(/^(\d{4})-(\d{2})-(\d{2})$/);
  if (m) {
    const [, y, mo, d] = m;
    const candidate = new Date(Date.UTC(Number(y), Number(mo) - 1, Number(d)));
    if (
      candidate.getUTCFullYear() === Number(y) &&
      candidate.getUTCMonth() === Number(mo) - 1 &&
      candidate.getUTCDate() === Number(d)
    ) {
      return candidate;
    }
    return null;
  }

  // DD/MM/YYYY or DD-MM-YYYY
  m = text.match(/^(\d{1,2})[/-](\d{1,2})[/-](\d{4})$/);
  if (m) {
    const [, d, mo, y] = m;
    const candidate = new Date(Date.UTC(Number(y), Number(mo) - 1, Number(d)));
    if (
      candidate.getUTCFullYear() === Number(y) &&
      candidate.getUTCMonth() === Number(mo) - 1 &&
      candidate.getUTCDate() === Number(d)
    ) {
      return candidate;
    }
    return null;
  }

  // DD Mon YYYY (e.g., 28 Dec 2026)
  m = text.match(/^(\d{1,2})\s+([A-Za-z]+),?\s+(\d{4})$/);
  if (m) {
    const [, d, mon, y] = m;
    const moIdx = MONTH_INDEX[mon.toLowerCase()];
    if (moIdx !== undefined) {
      const candidate = new Date(Date.UTC(Number(y), moIdx, Number(d)));
      if (candidate.getUTCDate() === Number(d) && candidate.getUTCMonth() === moIdx) {
        return candidate;
      }
    }
  }

  return null;
}

/**
 * Remind one day before due date, clamped to today; returns null once overdue.
 */
export function computeReminderDate(dueDateInput, today = new Date()) {
  const due = dueDateInput instanceof Date ? toUtcDateOnly(dueDateInput) : parseDueDate(dueDateInput);
  if (!due) return null;
  const current = toUtcDateOnly(today);
  if (due.getTime() < current.getTime()) return null;

  const oneDayBefore = new Date(due.getTime() - 24 * 60 * 60 * 1000);
  const chosen = oneDayBefore.getTime() < current.getTime() ? current : oneDayBefore;
  return formatIsoDate(chosen);
}
