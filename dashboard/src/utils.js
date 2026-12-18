/**
 * Shared utility functions for the CI/CDecoy dashboard.
 */

/** Format seconds into human-readable duration */
export function formatDuration(sec) {
  if (sec == null || sec <= 0) return "--";
  if (sec < 60) return Math.round(sec) + "s";
  if (sec < 3600) return Math.floor(sec / 60) + "m " + Math.round(sec % 60) + "s";
  const h = Math.floor(sec / 3600);
  const m = Math.round((sec % 3600) / 60);
  return h + "h " + m + "m";
}

/** Parse a value that might be dict, JSON string, or null */
export function parseDict(val) {
  if (val == null) return {};
  if (typeof val === "object") return val;
  if (typeof val === "string") {
    try {
      return JSON.parse(val);
    } catch {
      return {};
    }
  }
  return {};
}

/** Resolve IP from all possible field locations in an SSE event payload */
export function resolveIP(payload) {
  const d = parseDict(payload.data);
  const rd = parseDict(payload.raw_data);
  return (
    payload.source_ip ||
    payload.src_ip ||
    payload.client_ip ||
    d.client_ip ||
    d.source_ip ||
    d.src_ip ||
    d.ip ||
    rd.client_ip ||
    rd.source_ip ||
    rd.src_ip ||
    rd.ip ||
    ""
  );
}

/** Resolve username from all possible field locations */
export function resolveUser(payload) {
  const d = parseDict(payload.data);
  const rd = parseDict(payload.raw_data);
  return payload.username || payload.user || d.username || d.user || rd.username || rd.user || "";
}

/** Resolve command from all possible field locations */
export function resolveCommand(payload) {
  const d = parseDict(payload.data);
  const rd = parseDict(payload.raw_data);
  return (
    d.command ||
    d.input ||
    d.cmd ||
    rd.command ||
    rd.input ||
    rd.cmd ||
    payload.command ||
    payload.input ||
    ""
  );
}

/** Extract technique IDs from a mitre_techniques array */
export function techIds(arr) {
  if (!arr || arr.length === 0) return [];
  return arr.map((t) => (typeof t === "object" ? t.technique_id || "" : String(t))).filter(Boolean);
}

/** Format ISO timestamp to HH:MM:SS */
export function fmtTime(iso) {
  return new Date(iso).toLocaleTimeString("en-US", {
    hour12: false,
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

/** Relative time string: "2m ago", "3h ago", "1d ago" */
export function timeAgo(date) {
  const now = Date.now();
  const then = date instanceof Date ? date.getTime() : new Date(date).getTime();
  const diffSec = Math.max(0, Math.floor((now - then) / 1000));
  if (diffSec < 60) return diffSec + "s ago";
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return diffMin + "m ago";
  const diffHr = Math.floor(diffMin / 60);
  if (diffHr < 24) return diffHr + "h ago";
  const diffDay = Math.floor(diffHr / 24);
  if (diffDay < 30) return diffDay + "d ago";
  const diffMon = Math.floor(diffDay / 30);
  if (diffMon < 12) return diffMon + "mo ago";
  return Math.floor(diffDay / 365) + "y ago";
}

/** Truncate a string in the middle: "abcdefgh" -> "abc...fgh" */
export function truncateMiddle(str, len = 20) {
  if (!str || str.length <= len) return str || "";
  const keep = Math.max(4, len - 3); // minus 3 for the "..."
  const front = Math.ceil(keep / 2);
  const back = Math.floor(keep / 2);
  return str.slice(0, front) + "..." + str.slice(str.length - back);
}

/** Convert a 2-letter country code to a flag emoji via regional indicator symbols */
export function countryFlag(code) {
  if (!code || code.length !== 2) return "";
  const upper = code.toUpperCase();
  return String.fromCodePoint(...Array.from(upper, (c) => 0x1f1e6 + c.charCodeAt(0) - 65));
}

/** Download an array of rows as a CSV file */
export function downloadCSV(rows, headers, filename) {
  const csv = [
    headers.join(","),
    ...rows.map((r) => r.map((c) => `"${String(c).replace(/"/g, '""')}"`).join(",")),
  ].join("\n");
  const blob = new Blob([csv], { type: "text/csv" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}
