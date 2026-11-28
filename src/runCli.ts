import { once } from "node:events";
import fs from "node:fs";
import process from "node:process";
import type { Readable, Writable } from "node:stream";
import type { OcppVersion } from "./core/types.js";
import { sanitizeStream, type SanitizeSummary } from "./sanitizeStream.js";

export const VERSION = "0.1.0";

export interface CliArgs {
  ocpp?: OcppVersion;
  inPath?: string;
  outPath?: string;
  reportPath?: string;
  help: boolean;
  version: boolean;
}

export interface CliIo {
  stdin?: Readable;
  stdout?: Writable;
  stderr?: Writable;
}

const HELP_TEXT = `symbioen-ocpp-sanitizer v${VERSION}
Standalone, zero-network default-deny OCPP 1.6J / 2.0.1 log sanitizer.

Usage:
  symbioen-ocpp-sanitizer [options]

Options:
  --ocpp <1.6J|2.0.1>   OCPP protocol version (auto-detected if omitted)
  --in <path>           Input file (.csv, .ndjson, .json, or .gz; defaults to stdin)
  --out <path>          Sanitized NDJSON output file (defaults to stdout)
  --report <path>       Audit JSON summary file (defaults to stderr)
  -h, --help            Show this help message
  -v, --version         Print version

Exit codes:
  0  Clean run (piiLeaks === 0)
  1  PII leak detected (output aborted/unlinked) or fatal error
`;

export function parseCliArgs(argv: readonly string[]): CliArgs {
  const args: CliArgs = { help: false, version: false };
  for (let i = 0; i < argv.length; i++) {
    const token = argv[i]!;
    if (token === "-h" || token === "--help") {
      args.help = true;
      continue;
    }
    if (token === "-v" || token === "--version") {
      args.version = true;
      continue;
    }

    const eqIdx = token.indexOf("=");
    const flag = eqIdx >= 0 ? token.slice(0, eqIdx) : token;
    const readValue = (): string => {
      if (eqIdx >= 0) return token.slice(eqIdx + 1);
      const next = argv[++i];
      if (next === undefined || next.startsWith("-")) {
        throw new Error(`Missing value for ${flag}`);
      }
      return next;
    };

    if (flag === "--ocpp") {
      const v = readValue();
      if (v !== "1.6J" && v !== "2.0.1") {
        throw new Error(`Invalid --ocpp version "${v}"; expected "1.6J" or "2.0.1"`);
      }
      args.ocpp = v;
    } else if (flag === "--in") {
      const v = readValue();
      if (!v) throw new Error("Empty --in path");
      args.inPath = v;
    } else if (flag === "--out") {
      const v = readValue();
      if (!v) throw new Error("Empty --out path");
      args.outPath = v;
    } else if (flag === "--report") {
      const v = readValue();
      if (!v) throw new Error("Empty --report path");
      args.reportPath = v;
    } else {
      throw new Error(`Unknown argument: ${token}`);
    }
  }
  return args;
}

async function writeReport(summary: SanitizeSummary, reportPath: string | undefined, stderr: Writable): Promise<void> {
  const line = JSON.stringify(summary) + "\n";
  if (reportPath) {
    await fs.promises.writeFile(reportPath, line, "utf8");
  } else {
    stderr.write(line);
  }
}

async function closeAndUnlinkOut(outStream: fs.WriteStream | null, outPath: string | undefined): Promise<void> {
  if (outStream) {
    outStream.destroy();
    if (!outStream.closed) {
      await once(outStream, "close").catch(() => {});
    }
  }
  if (outPath) {
    await fs.promises.unlink(outPath).catch(() => {});
  }
}

export async function runCli(argv: readonly string[], io: CliIo = {}): Promise<number> {
  const stdin = io.stdin ?? process.stdin;
  const stdout = io.stdout ?? process.stdout;
  const stderr = io.stderr ?? process.stderr;

  let args: CliArgs;
  try {
    args = parseCliArgs(argv);
  } catch (err) {
    const msg = err instanceof Error ? err.message : "Invalid arguments";
    stderr.write(`${msg}\n`);
    return 1;
  }

  if (args.help) {
    stdout.write(HELP_TEXT);
    return 0;
  }
  if (args.version) {
    stdout.write(`${VERSION}\n`);
    return 0;
  }

  let inStream: Readable | null = null;
  let outFileStream: fs.WriteStream | null = null;

  try {
    if (args.inPath) {
      inStream = fs.createReadStream(args.inPath);
    } else {
      inStream = stdin;
    }

    const output: Writable = args.outPath
      ? (outFileStream = fs.createWriteStream(args.outPath, { encoding: "utf8" }))
      : stdout;

    const summary = await sanitizeStream({
      input: inStream,
      output,
      ocpp: args.ocpp,
      inputPath: args.inPath,
    });

    if (summary.piiLeaks > 0) {
      await closeAndUnlinkOut(outFileStream, args.outPath);
      outFileStream = null;
      await writeReport(summary, args.reportPath, stderr);
      return 1;
    }

    if (outFileStream) {
      outFileStream.end();
      await once(outFileStream, "finish");
      outFileStream = null;
    }

    await writeReport(summary, args.reportPath, stderr);
    return 0;
  } catch (err) {
    if (args.inPath && inStream) {
      inStream.destroy();
    }
    await closeAndUnlinkOut(outFileStream, args.outPath);
    const msg = err instanceof Error ? err.message : "Sanitization failed";
    stderr.write(`Error: ${msg}\n`);
    return 1;
  }
}
