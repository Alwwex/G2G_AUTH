// Date helpers for the "D.M.YYYY HH:mm:ss" format (e.g. 1.12.2026 23:35:18),
// interpreted in EXPIRY_TIMEZONE (default Europe/Prague), independent of the server's own timezone.

export const EXPIRY_TZ = process.env.EXPIRY_TIMEZONE || 'Europe/Prague';

function partsIn(tz, ms) {
  const p = {};
  for (const { type, value } of new Intl.DateTimeFormat('en-GB', {
    timeZone: tz,
    hourCycle: 'h23',
    year: 'numeric',
    month: 'numeric',
    day: 'numeric',
    hour: 'numeric',
    minute: 'numeric',
    second: 'numeric',
  }).formatToParts(new Date(ms))) {
    p[type] = Number(value);
  }
  return p;
}

// Offset (ms) of `tz` from UTC at instant `ms`.
function tzOffset(tz, ms) {
  const p = partsIn(tz, ms);
  return Date.UTC(p.year, p.month - 1, p.day, p.hour, p.minute, p.second) - (ms - (ms % 1000));
}

// "1.12.2026 23:35:18" -> epoch ms. Returns null for empty input, throws on a bad format.
export function parseLocalTime(str, tz = EXPIRY_TZ) {
  const s = String(str || '').trim();
  if (!s) return null;
  const m = s.match(/^(\d{1,2})\.\s?(\d{1,2})\.\s?(\d{4})(?:[\sT]+(\d{1,2}):(\d{2})(?::(\d{2}))?)?$/);
  if (!m) throw new Error(`Invalid time "${s}" (expected e.g. 1.12.2026 23:35:18)`);
  const [, d, mo, y, h = '0', mi = '0', se = '0'] = m;
  const asUtc = Date.UTC(+y, +mo - 1, +d, +h, +mi, +se);
  // Reject impossible dates/times like 32.13.2026 or 25:61 instead of letting them roll over.
  const check = new Date(asUtc);
  if (check.getUTCDate() !== +d || check.getUTCMonth() !== +mo - 1 || +h > 23 || +mi > 59 || +se > 59) {
    throw new Error(`Invalid time "${s}" (expected e.g. 1.12.2026 23:35:18)`);
  }
  let ms = asUtc - tzOffset(tz, asUtc);
  ms = asUtc - tzOffset(tz, ms); // second pass handles DST boundaries
  return ms;
}

// epoch ms -> "1.12.2026 23:35:18"
export function formatLocalTime(ms, tz = EXPIRY_TZ) {
  if (ms == null) return '';
  const p = partsIn(tz, ms);
  const pad = (n) => String(n).padStart(2, '0');
  return `${p.day}.${p.month}.${p.year} ${pad(p.hour)}:${pad(p.minute)}:${pad(p.second)}`;
}
