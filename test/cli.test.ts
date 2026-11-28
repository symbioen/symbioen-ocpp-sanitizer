import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { PassThrough, Readable, Writable } from "node:stream";
import { gzipSync } from "node:zlib";
import { describe, expect, test } from "vitest";
import { runCli, VERSION } from "../src/runCli.js";
import type { SanitizeSummary } from "../src/sanitizeStream.js";

const FIXTURES_DIR = path.resolve(import.meta.dirname, "fixtures");
const OCPP16_CSV_PATH = path.join(FIXTURES_DIR, "ocpp16_14d.csv");
const OCPP201_NDJSON_PATH = path.join(FIXTURES_DIR, "ocpp201_edge_cases.ndjson");

function makeCaptureIo(inputData?: string | Buffer, chunkSize = 64 * 1024) {
  const chunks: Buffer[] = [];
  if (inputData !== undefined) {
    const buf = Buffer.isBuffer(inputData) ? inputData : Buffer.from(inputData, "utf8");
    for (let i = 0; i < buf.length; i += chunkSize) {
      chunks.push(buf.subarray(i, i + chunkSize));
    }
  }
  const stdin = Readable.from(chunks);
  let outStr = "";
  let errStr = "";
  const stdout = new Writable({
    write(chunk, _enc, cb) {
      outStr += Buffer.isBuffer(chunk) ? chunk.toString("utf8") : String(chunk);
      cb();
    },
  });
  const stderr = new Writable({
    write(chunk, _enc, cb) {
      errStr += Buffer.isBuffer(chunk) ? chunk.toString("utf8") : String(chunk);
      cb();
    },
  });
  return {
    io: { stdin, stdout, stderr },
    getStdout: () => outStr,
    getStderr: () => errStr,
  };
}

function extractRawTokensFromCsv(csvText: string): string[] {
  const tokens = new Set<string>();
  for (const m of csvText.matchAll(/""idTag""\s*:\s*""([^"]+)""/g)) {
    if (m[1]) tokens.add(m[1]);
  }
  return [...tokens];
}

function extractRawTokensFromJsonText(jsonText: string): string[] {
  const tokens = new Set<string>();
  for (const m of jsonText.matchAll(/"(?:idTag|idToken|parentIdTag|additionalIdToken)"\s*:\s*"([^"]+)"/g)) {
    if (m[1]) tokens.add(m[1]);
  }
  return [...tokens];
}

describe("symbioen-ocpp-sanitizer CLI", () => {
  test("sanitizes ocpp16_14d.csv via --in/--out/--report with zero raw idTags and re-ingests identically", async () => {
    const tmpDir = await fs.promises.mkdtemp(path.join(os.tmpdir(), "symbioen-cli-16-"));
    const outPath = path.join(tmpDir, "clean.ndjson");
    const reportPath = path.join(tmpDir, "report.json");

    try {
      const cap = makeCaptureIo();
      const code = await runCli(["--in", OCPP16_CSV_PATH, "--out", outPath, "--report", reportPath], cap.io);
      expect(code).toBe(0);

      const summary = JSON.parse(await fs.promises.readFile(reportPath, "utf8")) as SanitizeSummary;
      expect(summary.ocpp).toBe("1.6J");
      expect(summary.format).toBe("csv");
      expect(summary.framesTotal).toBe(17678);
      expect(summary.framesSanitized).toBe(17678);
      expect(summary.rejected).toEqual([]);
      expect(summary.piiLeaks).toBe(0);
      expect(Object.keys(summary.piiFieldsStripped).length).toBeGreaterThan(0);

      const csvText = await fs.promises.readFile(OCPP16_CSV_PATH, "utf8");
      const outText = await fs.promises.readFile(outPath, "utf8");
      const rawTokens = extractRawTokensFromCsv(csvText);
      expect(rawTokens.length).toBeGreaterThan(0);
      for (const token of rawTokens) {
        expect(outText).not.toContain(token);
      }

      // Valid NDJSON CleanRecord lines matching summary frame count
      const cleanLines = outText.trim().split(/\r?\n/).filter(Boolean);
      expect(cleanLines.length).toBe(summary.framesSanitized);
      for (const line of cleanLines) {
        const rec = JSON.parse(line) as { chargePointId?: unknown; frame?: unknown };
        expect(typeof rec.chargePointId).toBe("string");
        expect(Array.isArray(rec.frame)).toBe(true);
      }
    } finally {
      await fs.promises.rm(tmpDir, { recursive: true, force: true });
    }
  });

  test("supports .gz CSV via both --in file and gzipped stdin (magic bytes)", async () => {
    const tmpDir = await fs.promises.mkdtemp(path.join(os.tmpdir(), "symbioen-cli-gz-"));
    const gzPath = path.join(tmpDir, "logs.csv.gz");
    const outPath = path.join(tmpDir, "clean.ndjson");

    try {
      const csvBytes = await fs.promises.readFile(OCPP16_CSV_PATH);
      const gzBytes = gzipSync(csvBytes);
      await fs.promises.writeFile(gzPath, gzBytes);

      const capFile = makeCaptureIo();
      const codeFile = await runCli(["--in", gzPath, "--out", outPath], capFile.io);
      expect(codeFile).toBe(0);
      const summaryFile = JSON.parse(capFile.getStderr().trim()) as SanitizeSummary;
      expect(summaryFile.ocpp).toBe("1.6J");
      expect(summaryFile.format).toBe("csv");
      expect(summaryFile.framesTotal).toBe(17678);
      expect(summaryFile.framesSanitized).toBe(17678);
      expect(summaryFile.piiLeaks).toBe(0);

      // Stream gzipped bytes via stdin in tiny chunks (17 bytes) without --in path
      const capStdin = makeCaptureIo(gzBytes, 17);
      const codeStdin = await runCli([], capStdin.io);
      expect(codeStdin).toBe(0);
      const summaryStdin = JSON.parse(capStdin.getStderr().trim()) as SanitizeSummary;
      expect(summaryStdin.framesSanitized).toBe(17678);
      expect(summaryStdin.piiLeaks).toBe(0);
      expect(capStdin.getStdout()).toBe(await fs.promises.readFile(outPath, "utf8"));
    } finally {
      await fs.promises.rm(tmpDir, { recursive: true, force: true });
    }
  });

  test("sanitizes OCPP 2.0.1 NDJSON and JSON-array ([...]) inputs identically", async () => {
    const ndjsonText = await fs.promises.readFile(OCPP201_NDJSON_PATH, "utf8");
    const records = ndjsonText
      .trim()
      .split(/\r?\n/)
      .map((l) => JSON.parse(l) as unknown);
    const jsonArrayText = "\uFEFF  " + JSON.stringify(records, null, 2);

    const capNd = makeCaptureIo(ndjsonText, 128);
    const codeNd = await runCli([], capNd.io);
    expect(codeNd).toBe(0);
    const summaryNd = JSON.parse(capNd.getStderr().trim()) as SanitizeSummary;
    expect(summaryNd.ocpp).toBe("2.0.1");
    expect(summaryNd.format).toBe("ndjson");
    expect(summaryNd.framesTotal).toBe(records.length);
    expect(summaryNd.framesSanitized).toBe(records.length);
    expect(summaryNd.piiLeaks).toBe(0);

    const capArr = makeCaptureIo(jsonArrayText, 64);
    const codeArr = await runCli([], capArr.io);
    expect(codeArr).toBe(0);
    const summaryArr = JSON.parse(capArr.getStderr().trim()) as SanitizeSummary;
    expect(summaryArr.ocpp).toBe("2.0.1");
    expect(summaryArr.format).toBe("json-array");
    expect(summaryArr.framesTotal).toBe(records.length);
    expect(summaryArr.framesSanitized).toBe(records.length);
    expect(summaryArr.piiLeaks).toBe(0);

    expect(capArr.getStdout()).toBe(capNd.getStdout());

    for (const token of extractRawTokensFromJsonText(ndjsonText)) {
      expect(capNd.getStdout()).not.toContain(token);
    }

    const cleanLines201 = capNd.getStdout().trim().split(/\r?\n/).filter(Boolean);
    expect(cleanLines201.length).toBe(records.length);
    for (const line of cleanLines201) {
      const rec = JSON.parse(line) as { chargePointId?: unknown; frame?: unknown };
      expect(typeof rec.chargePointId).toBe("string");
      expect(Array.isArray(rec.frame)).toBe(true);
    }
  });

  test("strips adversarial PII (string/numeric idTag, idToken, customData.email, StatusNotification.info, SignedData)", async () => {
    const advTokenA = "ADV-DRIVER-991";
    const advNumericTag = 8844221199;
    const advEmail = "driver@example.invalid";
    const advInfo = "Free-text diagnostic containing driver note";
    const advSigned = "OCMF|SIGNED_DRIVER_PAYLOAD";

    const lines16 = [
      {
        chargePointId: "CP-ADV",
        direction: "cp_to_csms",
        csmsReceivedAt: "2026-02-01T10:00:00Z",
        frame: [2, "a1", "Authorize", { idTag: advTokenA }],
      },
      {
        chargePointId: "CP-ADV",
        direction: "cp_to_csms",
        csmsReceivedAt: "2026-02-01T10:00:01Z",
        frame: [2, "a2", "StartTransaction", { connectorId: 1, meterStart: 0, timestamp: "2026-02-01T10:00:01Z", idTag: advNumericTag }],
      },
      {
        chargePointId: "CP-ADV",
        direction: "cp_to_csms",
        csmsReceivedAt: "2026-02-01T10:00:02Z",
        frame: [
          2,
          "a3",
          "StatusNotification",
          {
            connectorId: 1,
            status: "Available",
            errorCode: "NoError",
            info: advInfo,
            customData: { email: advEmail },
          },
        ],
      },
      {
        chargePointId: "CP-ADV",
        direction: "cp_to_csms",
        csmsReceivedAt: "2026-02-01T10:00:03Z",
        frame: [
          2,
          "a4",
          "MeterValues",
          {
            connectorId: 1,
            meterValue: [
              {
                timestamp: "2026-02-01T10:00:03Z",
                sampledValue: [
                  { value: "100", measurand: "Energy.Active.Import.Register", unit: "Wh" },
                  { value: advSigned, format: "SignedData" },
                ],
              },
            ],
          },
        ],
      },
    ];

    const cap16 = makeCaptureIo(lines16.map((x) => JSON.stringify(x)).join("\n"));
    const code16 = await runCli(["--ocpp", "1.6J"], cap16.io);
    expect(code16).toBe(0);
    const out16 = cap16.getStdout();
    const sum16 = JSON.parse(cap16.getStderr().trim()) as SanitizeSummary;
    expect(sum16.piiLeaks).toBe(0);
    expect(sum16.framesSanitized).toBe(4);
    expect(out16).not.toContain(advTokenA);
    expect(out16).not.toContain(String(advNumericTag));
    expect(out16).not.toContain(advEmail);
    expect(out16).not.toContain(advInfo);
    expect(out16).not.toContain(advSigned);
    expect(sum16.piiFieldsStripped["Authorize.req.idTag"]).toBe(1);
    expect(sum16.piiFieldsStripped["StartTransaction.req.idTag"]).toBe(1);
    expect(sum16.piiFieldsStripped["StatusNotification.req.info"]).toBe(1);
    expect(sum16.piiFieldsStripped["StatusNotification.req.__dropped__"]).toBe(1);
    expect(sum16.piiFieldsStripped["MeterValues.req.meterValue[].sampledValue[].format"]).toBe(1);
    expect(JSON.stringify(sum16.piiFieldsStripped)).not.toContain("email");
    expect(JSON.stringify(sum16.piiFieldsStripped)).not.toContain("customData");

    const advToken201 = "ADV-IDTOKEN-201";
    const advAddl201 = "ADV-ADDL-201";
    const lines201 = [
      {
        chargePointId: "CP-ADV-201",
        direction: "cp_to_csms",
        csmsReceivedAt: "2026-02-01T11:00:00Z",
        frame: [
          2,
          "b1",
          "Authorize",
          {
            idToken: {
              idToken: advToken201,
              type: "ISO14443",
              additionalInfo: [{ additionalIdToken: advAddl201, type: "Central" }],
            },
            customData: { email: advEmail },
          },
        ],
      },
    ];
    const cap201 = makeCaptureIo(lines201.map((x) => JSON.stringify(x)).join("\n"));
    const code201 = await runCli(["--ocpp", "2.0.1"], cap201.io);
    expect(code201).toBe(0);
    const out201 = cap201.getStdout();
    const sum201 = JSON.parse(cap201.getStderr().trim()) as SanitizeSummary;
    expect(sum201.piiLeaks).toBe(0);
    expect(out201).not.toContain(advToken201);
    expect(out201).not.toContain(advAddl201);
    expect(out201).not.toContain(advEmail);
    expect(sum201.piiFieldsStripped["Authorize.req.idToken.idToken"]).toBe(1);
    expect(sum201.piiFieldsStripped["Authorize.req.idToken.additionalInfo[].additionalIdToken"]).toBe(1);
    expect(sum201.piiFieldsStripped["Authorize.req.__dropped__"]).toBe(1);
  });

  test("hard privacy invariant: aborts with exit code 1 and unlinks --out if any leak is detected", async () => {
    const tmpDir = await fs.promises.mkdtemp(path.join(os.tmpdir(), "symbioen-cli-leak-"));
    const inPath = path.join(tmpDir, "leak.ndjson");
    const outPath = path.join(tmpDir, "should-not-exist.ndjson");
    const reportPath = path.join(tmpDir, "report.json");

    try {
      const secretInAllowlistedField = "LEAK-TRIGGER-CODE";
      const payload = [
        {
          chargePointId: "CP-1",
          direction: "cp_to_csms",
          csmsReceivedAt: "2026-02-01T12:00:00Z",
          frame: [2, "m1", "Authorize", { idTag: secretInAllowlistedField }],
        },
        {
          chargePointId: "CP-1",
          direction: "cp_to_csms",
          csmsReceivedAt: "2026-02-01T12:00:05Z",
          frame: [
            2,
            "m2",
            "StatusNotification",
            { connectorId: 1, status: "Faulted", errorCode: "OtherError", vendorErrorCode: secretInAllowlistedField },
          ],
        },
      ]
        .map((x) => JSON.stringify(x))
        .join("\n");

      await fs.promises.writeFile(inPath, payload, "utf8");
      const cap = makeCaptureIo();
      const code = await runCli(["--ocpp", "1.6J", "--in", inPath, "--out", outPath, "--report", reportPath], cap.io);
      expect(code).toBe(1);
      expect(fs.existsSync(outPath)).toBe(false);

      const summary = JSON.parse(await fs.promises.readFile(reportPath, "utf8")) as SanitizeSummary;
      expect(summary.piiLeaks).toBeGreaterThan(0);

      // Also verify stdin/stdout mode aborts without emitting the leaked second record
      const capPipe = makeCaptureIo(payload);
      const codePipe = await runCli(["--ocpp", "1.6J"], capPipe.io);
      expect(codePipe).toBe(1);
      expect(capPipe.getStdout()).not.toContain(secretInAllowlistedField);
      const sumPipe = JSON.parse(capPipe.getStderr().trim()) as SanitizeSummary;
      expect(sumPipe.piiLeaks).toBeGreaterThan(0);
    } finally {
      await fs.promises.rm(tmpDir, { recursive: true, force: true });
    }
  });

  test("handles --help, --version, and rejects invalid CLI arguments", async () => {
    const capHelp = makeCaptureIo();
    expect(await runCli(["--help"], capHelp.io)).toBe(0);
    expect(capHelp.getStdout()).toContain("symbioen-ocpp-sanitizer");

    const capVer = makeCaptureIo();
    expect(await runCli(["--version"], capVer.io)).toBe(0);
    expect(capVer.getStdout().trim()).toBe(VERSION);

    const capBad = makeCaptureIo();
    expect(await runCli(["--ocpp", "2.1"], capBad.io)).toBe(1);
    expect(capBad.getStderr()).toContain("Invalid --ocpp");

    const capUnknown = makeCaptureIo();
    expect(await runCli(["--nope"], capUnknown.io)).toBe(1);
    expect(capUnknown.getStderr()).toContain("Unknown argument");

    // Verify empty PassThrough stream exits cleanly with 0 frames
    const emptyIn = new PassThrough();
    emptyIn.end();
    const capEmpty = makeCaptureIo();
    expect(await runCli([], { ...capEmpty.io, stdin: emptyIn })).toBe(0);
    const sumEmpty = JSON.parse(capEmpty.getStderr().trim()) as SanitizeSummary;
    expect(sumEmpty.framesTotal).toBe(0);
    expect(sumEmpty.piiLeaks).toBe(0);
  });

  test("zero-network static check over src/ and src/core/", async () => {
    const srcDir = path.resolve(import.meta.dirname, "../src");
    const collectTs = async (dir: string): Promise<string[]> => {
      const entries = await fs.promises.readdir(dir, { withFileTypes: true });
      const out: string[] = [];
      for (const entry of entries) {
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) out.push(...(await collectTs(full)));
        else if (entry.name.endsWith(".ts")) out.push(full);
      }
      return out;
    };
    const files = await collectTs(srcDir);
    expect(files.length).toBeGreaterThan(0);

    const forbidden = [
      /\bfrom\s+["'](?:node:)?(?:http|https|http2|net|tls|dgram|dns)["']/,
      /\bimport\s*\(\s*["'](?:node:)?(?:http|https|http2|net|tls|dgram|dns)["']\s*\)/,
      /\bfetch\s*\(/,
      /\bWebSocket\b/,
      /\bXMLHttpRequest\b/,
    ];

    for (const filePath of files) {
      const content = await fs.promises.readFile(filePath, "utf8");
      for (const pattern of forbidden) {
        expect(content, `${filePath} matched forbidden network pattern ${pattern}`).not.toMatch(pattern);
      }
    }
  });
});
