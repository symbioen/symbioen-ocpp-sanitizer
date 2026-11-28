// Log readers: the dataset CSV (timestamp,id,action,msg) and NDJSON. Pure and browser-safe.
import type { Iso } from "./types.js";

export type Direction = "cp_to_csms" | "csms_to_cp";

/** One OCPP frame as read from a log, before sanitizing. `frame` is untrusted. */
export interface RawRecord {
  chargePointId: string;
  direction: Direction | null; // null = the source doesn't say; derived from the action by the sanitizer
  csmsReceivedAt: Iso | null;
  frame: unknown;
}

export interface ParsedLog {
  framesTotal: number;
  records: RawRecord[];
  rejected: string[]; // one reason per rejected frame, never containing frame content
}

/** UTC ISO-8601 or null. Strings without a zone are refused: Date.parse would read them as local time. */
export function iso(v: unknown): Iso | null {
  if (typeof v !== "string" || !/(Z|[+-]\d\d:?\d\d)$/.test(v)) return null;
  const t = Date.parse(v);
  return Number.isNaN(t) ? null : new Date(t).toISOString();
}

/** RFC 4180: quoted fields, "" escapes, CR/LF inside quotes, CRLF or LF row ends. */
function csvRows(text: string): { rows: string[][]; unterminated: boolean } {
  const rows: string[][] = [];
  let row: string[] = [];
  let field = "";
  let quoted = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (quoted) {
      if (c !== '"') field += c;
      else if (text[i + 1] === '"') (field += '"'), i++;
      else quoted = false;
    } else if (c === '"') quoted = true;
    else if (c === ",") row.push(field), (field = "");
    else if (c === "\n" || c === "\r") {
      if (c === "\r" && text[i + 1] === "\n") i++;
      row.push(field), rows.push(row), (row = []), (field = "");
    } else field += c;
  }
  if (field !== "" || row.length > 0) row.push(field), rows.push(row);
  return { rows, unterminated: quoted };
}

/**
 * Dataset CSV. `timestamp` becomes csmsReceivedAt: the source schema (kwwhat models/staging/raw/staging.yml)
 * documents it as "Timestamp when the OCPP message was received", i.e. the CSMS log time of the frame.
 * For frames the CSMS sent (its CALLs, its replies) it is the send time; join only uses it as a receive
 * time for frames that came from the charger. There is no direction column: the sanitizer derives it.
 */
export function parseCsv(text: string): ParsedLog {
  const { rows, unterminated } = csvRows(text.replace(/^\uFEFF/, ""));
  const header = rows.shift() ?? [];
  const [ti, ii, mi] = ["timestamp", "id", "msg"].map((n) => header.indexOf(n));
  if (ti === undefined || ii === undefined || mi === undefined || ti < 0 || ii < 0 || mi < 0)
    throw new Error("CSV header must contain timestamp, id and msg columns");
  const out: ParsedLog = { framesTotal: 0, records: [], rejected: [] };
  rows.forEach((r, n) => {
    if (r.length === 1 && r[0] === "") return; // blank line, not a frame
    out.framesTotal++;
    if (unterminated && n === rows.length - 1) return void out.rejected.push("unterminated quoted field");
    if (r.length !== header.length) return void out.rejected.push(`expected ${header.length} columns`);
    const ts = iso(r[ti]);
    if (!ts) return void out.rejected.push("timestamp is not ISO-8601 with a zone");
    const cp = r[ii] ?? "";
    if (!cp) return void out.rejected.push("empty charge point id");
    try {
      out.records.push({ chargePointId: cp, direction: null, csmsReceivedAt: ts, frame: JSON.parse(r[mi] ?? "") });
    } catch {
      out.rejected.push("msg is not valid JSON");
    }
  });
  return out;
}

/** NDJSON lines of {chargePointId, direction?, csmsReceivedAt?, frame}. */
export function parseNdjson(text: string): ParsedLog {
  const out: ParsedLog = { framesTotal: 0, records: [], rejected: [] };
  for (const line of text.split(/\r?\n/)) {
    if (!line.trim()) continue;
    out.framesTotal++;
    let o: unknown;
    try {
      o = JSON.parse(line);
    } catch {
      out.rejected.push("line is not valid JSON");
      continue;
    }
    if (typeof o !== "object" || o === null || Array.isArray(o)) {
      out.rejected.push("line is not a JSON object");
      continue;
    }
    const { chargePointId, direction, csmsReceivedAt, frame } = o as Record<string, unknown>;
    if (typeof chargePointId !== "string" || !chargePointId) out.rejected.push("missing chargePointId");
    else if (direction != null && direction !== "cp_to_csms" && direction !== "csms_to_cp")
      out.rejected.push("direction must be cp_to_csms or csms_to_cp");
    else if (csmsReceivedAt != null && !iso(csmsReceivedAt))
      out.rejected.push("csmsReceivedAt is not ISO-8601 with a zone");
    else out.records.push({ chargePointId, direction: direction ?? null, csmsReceivedAt: iso(csmsReceivedAt), frame });
  }
  return out;
}

/** NDJSON when the first non-blank character is "{", else CSV. */
export const parseLog = (text: string): ParsedLog =>
  text.trimStart().startsWith("{") ? parseNdjson(text) : parseCsv(text);
