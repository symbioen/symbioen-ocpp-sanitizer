// Streaming default-deny OCPP sanitizer over @symbioen/ocpp-core's ingest/sanitize primitives.
// Zero network calls; supports plain or .gz CSV, NDJSON, and JSON-array inputs.
import { once } from "node:events";
import { Readable, type Writable } from "node:stream";
import { StringDecoder } from "node:string_decoder";
import { createGunzip } from "node:zlib";
import type { OcppVersion } from "./core/types.js";
import { tally } from "./core/tally.js";
import { iso, type RawRecord } from "./core/csv.js";
import {
  createIncrementalLeakChecker,
  createSanitizer,
  isObj,
  type IncrementalLeakChecker,
  type SanitizerStream,
} from "./core/sanitize.js";
import { JsonArraySplitter } from "./jsonArrayStream.js";

export type InputFormat = "csv" | "ndjson" | "json-array";

export interface SanitizeSummary {
  ocpp: OcppVersion;
  format: InputFormat;
  framesTotal: number;
  framesSanitized: number;
  rejected: { reason: string; count: number }[];
  piiFieldsStripped: Record<string, number>;
  piiLeaks: number;
}

export interface SanitizeStreamOptions {
  input: Readable;
  output: Writable;
  ocpp?: OcppVersion;
  inputPath?: string;
}

const AUTO_DETECT_SAMPLE_LIMIT = 200;
const WRITE_FLUSH_BYTES = 32 * 1024;
const TEXT_SLICE_CHARS = 64 * 1024;

function scoreRecordForProtocol(r: RawRecord, scores: { s16: number; s201: number }): void {
  const f = r.frame;
  if (!Array.isArray(f) || f[0] !== 2 || typeof f[2] !== "string") return;
  const action = f[2];
  const payload = isObj(f[3]) ? f[3] : null;

  if (
    action === "TransactionEvent" ||
    action === "NotifyEvent" ||
    action === "RequestStartTransaction" ||
    action === "RequestStopTransaction" ||
    action === "NotifyReport" ||
    action === "GetVariables" ||
    action === "SetVariables"
  ) {
    scores.s201 += 5;
  } else if (
    action === "StartTransaction" ||
    action === "StopTransaction" ||
    action === "RemoteStartTransaction" ||
    action === "RemoteStopTransaction" ||
    action === "MeterValues" ||
    action === "GetConfiguration" ||
    action === "ChangeConfiguration"
  ) {
    scores.s16 += 5;
  } else if (action === "StatusNotification" && payload) {
    if ("connectorStatus" in payload || "evseId" in payload) scores.s201 += 3;
    if ("status" in payload || "errorCode" in payload) scores.s16 += 3;
  } else if (action === "Authorize" && payload) {
    if ("idToken" in payload) scores.s201 += 3;
    if ("idTag" in payload) scores.s16 += 3;
  } else if (action === "BootNotification" && payload) {
    if ("chargingStation" in payload) scores.s201 += 3;
    if ("chargePointVendor" in payload) scores.s16 += 3;
  } else if (action === "ChangeAvailability" && payload) {
    if ("operationalStatus" in payload) scores.s201 += 3;
    if ("type" in payload) scores.s16 += 3;
  } else if (action === "SetChargingProfile" && payload) {
    if ("chargingProfile" in payload) scores.s201 += 3;
    if ("csChargingProfiles" in payload) scores.s16 += 3;
  } else if ((action === "UnlockConnector" || action === "Reset") && payload) {
    if ("evseId" in payload) scores.s201 += 3;
  }
}

async function openDecodedByteStream(input: Readable, inputPath?: string): Promise<Readable> {
  const iter = input[Symbol.asyncIterator]();
  const initialChunks: Buffer[] = [];
  let initialLen = 0;

  while (initialLen < 2) {
    const next = await iter.next();
    if (next.done) break;
    const buf = Buffer.isBuffer(next.value) ? next.value : Buffer.from(String(next.value), "utf8");
    if (buf.length > 0) {
      initialChunks.push(buf);
      initialLen += buf.length;
    }
  }

  const head = Buffer.concat(initialChunks);
  const hasGzipMagic = head.length >= 2 && head[0] === 0x1f && head[1] === 0x8b;
  const hasGzipExt = Boolean(inputPath && inputPath.toLowerCase().endsWith(".gz"));

  async function* replay(): AsyncGenerator<Buffer> {
    if (head.length > 0) yield head;
    while (true) {
      const next = await iter.next();
      if (next.done) break;
      const buf = Buffer.isBuffer(next.value) ? next.value : Buffer.from(String(next.value), "utf8");
      if (buf.length > 0) yield buf;
    }
  }

  const rawReadable = Readable.from(replay());
  if (hasGzipMagic || hasGzipExt) {
    const gunzip = createGunzip();
    rawReadable.on("error", (err) => gunzip.destroy(err));
    return rawReadable.pipe(gunzip);
  }
  return rawReadable;
}

async function writeWithBackpressure(output: Writable, chunk: string): Promise<void> {
  if (chunk.length === 0) return;
  if (!output.write(chunk)) {
    await once(output, "drain");
  }
}

export async function sanitizeStream(options: SanitizeStreamOptions): Promise<SanitizeSummary> {
  const { input, output, inputPath } = options;

  let lockedOcpp: OcppVersion | null = options.ocpp ?? null;
  let sanitizer: SanitizerStream | null = lockedOcpp ? createSanitizer(lockedOcpp, true) : null;
  let leakChecker: IncrementalLeakChecker | null = sanitizer
    ? createIncrementalLeakChecker(sanitizer.secrets)
    : null;

  const scores = { s16: 0, s201: 0 };
  const sampleBuf: RawRecord[] = [];

  let mode: "undetermined" | InputFormat = "undetermined";
  let leadBuf = "";
  let framesTotal = 0;
  let framesSanitized = 0;
  let piiLeaks = 0;
  let aborted = false;
  const parseRejected: string[] = [];

  // CSV parser state (boxed so TS control-flow analysis does not over-narrow across closures)
  const csv: {
    row: string[];
    field: string;
    state: "start_field" | "unquoted" | "in_quotes" | "quote_in_quotes";
    pendingCr: boolean;
    header: { ti: number; ii: number; mi: number; len: number } | null;
  } = {
    row: [],
    field: "",
    state: "start_field",
    pendingCr: false,
    header: null,
  };

  // NDJSON & JSON-array state
  let ndjsonBuf = "";
  const jsonArraySplitter = new JsonArraySplitter();

  let writeBuf = "";

  const flushWriteBuf = async (): Promise<void> => {
    if (aborted || writeBuf.length === 0) return;
    const chunk = writeBuf;
    writeBuf = "";
    await writeWithBackpressure(output, chunk);
  };

  const emitCleanRecord = (raw: RawRecord): void => {
    if (aborted || !sanitizer || !leakChecker) return;
    const { record: rec } = sanitizer.push(raw);
    if (!rec) return;
    // Hard privacy invariant: check before queuing any serialized output.
    if (leakChecker.hasLeak(rec)) {
      piiLeaks++;
      aborted = true;
      writeBuf = "";
      return;
    }
    framesSanitized++;
    writeBuf += JSON.stringify(rec) + "\n";
  };

  const lockProtocol = (ocpp: OcppVersion): void => {
    lockedOcpp = ocpp;
    sanitizer = createSanitizer(ocpp, true);
    leakChecker = createIncrementalLeakChecker(sanitizer.secrets);
    for (const r of sampleBuf) {
      if (aborted) break;
      emitCleanRecord(r);
    }
    sampleBuf.length = 0;
  };

  const handleRawRecord = (raw: RawRecord): void => {
    if (aborted) return;
    if (lockedOcpp === null) {
      sampleBuf.push(raw);
      scoreRecordForProtocol(raw, scores);
      if (Math.abs(scores.s201 - scores.s16) >= 3 || sampleBuf.length >= AUTO_DETECT_SAMPLE_LIMIT) {
        lockProtocol(scores.s201 > scores.s16 ? "2.0.1" : "1.6J");
      }
      return;
    }
    emitCleanRecord(raw);
  };

  const emitCsvRow = (r: string[], unterminated: boolean): void => {
    if (csv.header === null) {
      const [ti, ii, mi] = ["timestamp", "id", "msg"].map((n) => r.indexOf(n));
      if (ti === undefined || ii === undefined || mi === undefined || ti < 0 || ii < 0 || mi < 0) {
        throw new Error("CSV header must contain timestamp, id and msg columns");
      }
      csv.header = { ti, ii, mi, len: r.length };
      return;
    }
    if (r.length === 1 && r[0] === "") return;
    framesTotal++;
    if (unterminated) {
      parseRejected.push("unterminated quoted field");
      return;
    }
    if (r.length !== csv.header.len) {
      parseRejected.push(`expected ${csv.header.len} columns`);
      return;
    }
    const ts = iso(r[csv.header.ti]);
    if (!ts) {
      parseRejected.push("timestamp is not ISO-8601 with a zone");
      return;
    }
    const cp = r[csv.header.ii] ?? "";
    if (!cp) {
      parseRejected.push("empty charge point id");
      return;
    }
    let frame: unknown;
    try {
      frame = JSON.parse(r[csv.header.mi] ?? "");
    } catch {
      parseRejected.push("msg is not valid JSON");
      return;
    }
    handleRawRecord({ chargePointId: cp, direction: null, csmsReceivedAt: ts, frame });
  };

  const feedCsv = (s: string): void => {
    let i = 0;
    const len = s.length;
    while (i < len && !aborted) {
      if (csv.pendingCr) {
        csv.pendingCr = false;
        if (s.charCodeAt(i) === 10) {
          i++;
          continue;
        }
      }
      if (csv.state === "start_field") {
        if (s.charCodeAt(i) === 34) {
          csv.state = "in_quotes";
          i++;
        } else {
          csv.state = "unquoted";
        }
        continue;
      }
      if (csv.state === "in_quotes") {
        const q = s.indexOf('"', i);
        if (q === -1) {
          const slice = s.slice(i);
          csv.field = csv.field === "" ? slice : csv.field + slice;
          break;
        }
        if (q > i) {
          const slice = s.slice(i, q);
          csv.field = csv.field === "" ? slice : csv.field + slice;
        }
        csv.state = "quote_in_quotes";
        i = q + 1;
        continue;
      }
      if (csv.state === "quote_in_quotes") {
        if (s.charCodeAt(i) === 34) {
          csv.field += '"';
          csv.state = "in_quotes";
          i++;
        } else {
          csv.state = "unquoted";
        }
        continue;
      }
      const start = i;
      while (i < len) {
        const ch = s.charCodeAt(i);
        if (ch === 44 || ch === 10 || ch === 13 || ch === 34) break;
        i++;
      }
      if (i > start) {
        const slice = s.slice(start, i);
        csv.field = csv.field === "" ? slice : csv.field + slice;
      }
      if (i >= len) break;
      const ch = s.charCodeAt(i);
      if (ch === 44) {
        csv.row.push(csv.field);
        csv.field = "";
        csv.state = "start_field";
        i++;
      } else if (ch === 10) {
        csv.row.push(csv.field);
        csv.field = "";
        emitCsvRow(csv.row, false);
        csv.row = [];
        csv.state = "start_field";
        i++;
      } else if (ch === 13) {
        csv.row.push(csv.field);
        csv.field = "";
        emitCsvRow(csv.row, false);
        csv.row = [];
        csv.state = "start_field";
        csv.pendingCr = true;
        i++;
      } else {
        csv.state = "in_quotes";
        i++;
      }
    }
  };

  const emitJsonRecordLine = (line: string): void => {
    if (!line.trim()) return;
    framesTotal++;
    let o: unknown;
    try {
      o = JSON.parse(line);
    } catch {
      parseRejected.push("line is not valid JSON");
      return;
    }
    if (typeof o !== "object" || o === null || Array.isArray(o)) {
      parseRejected.push("line is not a JSON object");
      return;
    }
    const { chargePointId, direction, csmsReceivedAt, frame } = o as Record<string, unknown>;
    if (typeof chargePointId !== "string" || !chargePointId) {
      parseRejected.push("missing chargePointId");
    } else if (direction != null && direction !== "cp_to_csms" && direction !== "csms_to_cp") {
      parseRejected.push("direction must be cp_to_csms or csms_to_cp");
    } else if (csmsReceivedAt != null && !iso(csmsReceivedAt)) {
      parseRejected.push("csmsReceivedAt is not ISO-8601 with a zone");
    } else {
      handleRawRecord({
        chargePointId,
        direction: direction ?? null,
        csmsReceivedAt: iso(csmsReceivedAt),
        frame,
      });
    }
  };

  const feedNdjson = (s: string): void => {
    let i = 0;
    while (i < s.length && !aborted) {
      const nl = s.indexOf("\n", i);
      if (nl === -1) {
        ndjsonBuf += s.slice(i);
        break;
      }
      const segment = s.slice(i, nl);
      const fullLine = ndjsonBuf === "" ? segment : ndjsonBuf + segment;
      ndjsonBuf = "";
      emitJsonRecordLine(fullLine.endsWith("\r") ? fullLine.slice(0, -1) : fullLine);
      i = nl + 1;
    }
  };

  const feedJsonArray = (s: string): void => {
    const elements = jsonArraySplitter.push(s);
    for (const elem of elements) {
      if (aborted) break;
      emitJsonRecordLine(elem);
    }
  };

  const feedTextChunk = async (textChunk: string): Promise<void> => {
    if (textChunk.length === 0 || aborted) return;
    for (let pos = 0; pos < textChunk.length && !aborted; pos += TEXT_SLICE_CHARS) {
      const slice = textChunk.slice(pos, pos + TEXT_SLICE_CHARS);
      if (mode === "undetermined") {
        leadBuf += slice;
        const noBom = leadBuf.replace(/^\uFEFF/, "");
        const trimmed = noBom.trimStart();
        if (trimmed.length > 0) {
          mode = trimmed.startsWith("[") ? "json-array" : trimmed.startsWith("{") ? "ndjson" : "csv";
          leadBuf = "";
          if (mode === "json-array") feedJsonArray(noBom);
          else if (mode === "ndjson") feedNdjson(noBom);
          else feedCsv(noBom);
        }
      } else if (mode === "json-array") {
        feedJsonArray(slice);
      } else if (mode === "ndjson") {
        feedNdjson(slice);
      } else {
        feedCsv(slice);
      }
      if (!aborted && writeBuf.length >= WRITE_FLUSH_BYTES) {
        await flushWriteBuf();
      }
    }
  };

  const byteStream = await openDecodedByteStream(input, inputPath);
  const decoder = new StringDecoder("utf8");

  try {
    for await (const rawChunk of byteStream) {
      if (aborted) break;
      const text = typeof rawChunk === "string" ? rawChunk : decoder.write(rawChunk as Buffer);
      await feedTextChunk(text);
    }
    if (!aborted) {
      const tail = decoder.end();
      if (tail.length > 0) {
        await feedTextChunk(tail);
      }
    }
  } finally {
    if (aborted) {
      byteStream.destroy();
    }
  }

  if (!aborted) {
    if (mode === "undetermined") {
      // Empty or whitespace-only input
      const finalOcpp = lockedOcpp ?? "1.6J";
      return {
        ocpp: finalOcpp,
        format: "csv",
        framesTotal: 0,
        framesSanitized: 0,
        rejected: [],
        piiFieldsStripped: {},
        piiLeaks: 0,
      };
    }

    if (mode === "csv") {
      if (csv.state === "quote_in_quotes") csv.state = "unquoted";
      const unterminated = csv.state === "in_quotes";
      if (csv.field !== "" || csv.row.length > 0) {
        csv.row.push(csv.field);
        emitCsvRow(csv.row, unterminated);
        csv.field = "";
        csv.row = [];
      } else if (csv.header === null) {
        throw new Error("CSV header must contain timestamp, id and msg columns");
      }
    } else if (mode === "ndjson") {
      if (ndjsonBuf.length > 0) {
        const line = ndjsonBuf.endsWith("\r") ? ndjsonBuf.slice(0, -1) : ndjsonBuf;
        ndjsonBuf = "";
        emitJsonRecordLine(line);
      }
    } else {
      const rest = jsonArraySplitter.end();
      for (const elem of rest) {
        if (aborted) break;
        emitJsonRecordLine(elem);
      }
    }

    if (!aborted && lockedOcpp === null) {
      lockProtocol(scores.s201 > scores.s16 ? "2.0.1" : "1.6J");
    }

    if (!aborted) {
      await flushWriteBuf();
    }
  }

  const finalOcpp = lockedOcpp ?? (scores.s201 > scores.s16 ? "2.0.1" : "1.6J");
  const finalFormat: InputFormat = mode === "undetermined" ? "csv" : mode;
  const summary: SanitizeSummary = {
    ocpp: finalOcpp,
    format: finalFormat,
    framesTotal,
    framesSanitized,
    rejected: tally([...parseRejected, ...(sanitizer?.rejected ?? [])]),
    piiFieldsStripped: sanitizer?.piiFieldsStripped ?? {},
    piiLeaks,
  };

  if (leakChecker && leakChecker.hasLeak(summary)) {
    summary.piiLeaks++;
  }

  return summary;
}
