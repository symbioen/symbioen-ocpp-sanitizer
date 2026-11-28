# `symbioen-ocpp-sanitizer` (MIT)

Standalone, zero-network, default-deny CLI sanitizer for **OCPP 1.6J** and **OCPP 2.0.1** logs.
Designed so operator security teams can audit the entire wrapper and underlying sanitizer in ~10 minutes and run it locally inside their own infrastructure before sharing any telemetry.

---

## Security & Privacy Model (10-Minute Audit)

1. **Default-Deny Allowlist (`src/core/sanitize.ts`)**
   - Only explicitly allowlisted OCPP fields required for availability, reliability, energy, occupancy, MTTR, and fault attribution survive.
   - Driver identifiers (`idTag`, `parentIdTag`, `idToken`, `additionalIdToken`, `groupIdToken`), payment references, free-text fields (`StatusNotification.info`, `DataTransfer.data`, `CALLERROR.errorDescription` / `errorDetails`), `SignedData` / `signedMeterValue` payloads, serial numbers (`chargingStation.serialNumber`, `iccid`, `imsi`, `meterSerialNumber`), and any custom/vendor fields (`customData`, etc.) are dropped.
   - Unknown OCPP actions normalize to `"UNKNOWN"`, and `piiFieldsStripped` never echoes untrusted input key names (non-schema keys bucket under `<Action|UNKNOWN>.<side>.__dropped__`).
2. **Hard Leak-Check Gate Before Output**
   - Every secret string seen in `idTag`, `parentIdTag`, `idToken`, or `additionalIdToken` is registered in memory (`createIncrementalLeakChecker(sanitizer.secrets)`).
   - **Before any sanitized record is written**, `leakChecker.hasLeak(rec)` checks the serialized record against all observed secrets.
   - If `piiLeaks > 0`, execution aborts immediately, removes (`unlink`) `--out` if created, writes the summary with `piiLeaks > 0` to `--report` / `stderr`, and exits with code `1`.
3. **Zero Network, Zero Third-Party Runtime Dependencies**
   - `package.json` has zero runtime dependencies (`node:*` built-ins only: `node:fs`, `node:stream`, `node:zlib`, `node:string_decoder`, `node:events`, `node:process`).
   - No `fetch`, `http`, `https`, `net`, `tls`, `dgram`, `dns`, or `WebSocket` imports anywhere in `src/`.

---

## Supported Input Formats

Format and `.gz` compression are auto-detected automatically:

| Input | Detection | Compression |
|---|---|---|
| **CSV** (`timestamp,id,action,msg`) | Default when first non-whitespace char is not `{` or `[` | Plain or `.gz` (via `.gz` suffix or `0x1f 0x8b` magic bytes) |
| **NDJSON** (`{chargePointId, direction?, csmsReceivedAt?, frame}` per line) | First non-whitespace char is `{` | Plain or `.gz` |
| **JSON array** (`[ {...}, {...} ]`) | First non-whitespace char is `[` | Plain or `.gz` |

All formats stream incrementally without buffering full files in memory.

---

## CLI Flags & Usage

```text
symbioen-ocpp-sanitizer [options]

  --ocpp <1.6J|2.0.1>   OCPP protocol version (auto-detected from initial frames if omitted)
  --in <path>           Input file (.csv, .ndjson, .json, or .gz; defaults to stdin)
  --out <path>          Sanitized NDJSON output file (defaults to stdout)
  --report <path>       Audit JSON summary file (defaults to stderr)
  -h, --help            Show help
  -v, --version         Print version
```

### Examples

```bash
# Sanitize a plain or gzipped CSV export
symbioen-ocpp-sanitizer --in site_logs.csv.gz --out clean.ndjson --report audit.json

# Stream from stdin to stdout, audit JSON on stderr
gunzip -c site_logs.ndjson.gz | symbioen-ocpp-sanitizer --ocpp 2.0.1 > clean.ndjson 2> audit.json

# Pipe compressed input directly via stdin (magic-byte auto-detected)
symbioen-ocpp-sanitizer < site_logs.csv.gz > clean.ndjson
```

---

## Output & Exit Codes

- **Output (`--out` / `stdout`):** Sanitized NDJSON (`CleanRecord` lines: `{ chargePointId, direction, csmsReceivedAt, frame }`), directly ingestible by `@symbioen/ocpp-core` and the Symbioen OCPP Verifier web/desktop app.
- **Audit Summary (`--report` / `stderr`):**
  ```json
  {
    "ocpp": "1.6J",
    "format": "csv",
    "framesTotal": 17678,
    "framesSanitized": 17678,
    "rejected": [],
    "piiFieldsStripped": { "Authorize.req.idTag": 180 },
    "piiLeaks": 0
  }
  ```
- **Exit Codes:**
  - `0` — Clean run (`piiLeaks === 0`).
  - `1` — Leak detected (`piiLeaks > 0`, `--out` removed) or fatal input/CLI error.
