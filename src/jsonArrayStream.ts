export class SafeParseError extends Error {
  constructor(staticMessage: string) {
    super(staticMessage);
    this.name = "SafeParseError";
  }
}

/**
 * Depth-aware incremental JSON-array splitter.
 * Streams a top-level JSON array `[ { ... }, { ... } ]` one object element at a time
 * without buffering the entire file in memory or echoing raw bytes in error messages.
 */
export class JsonArraySplitter {
  private state: "before_open" | "expect_value_or_end" | "in_value" | "expect_comma_or_end" | "done" =
    "before_open";
  private depth = 0;
  private inString = false;
  private escaped = false;
  private elemBuf = "";
  private bomChecked = false;
  private readonly maxElementChars: number;

  constructor(maxElementChars = 4 * 1024 * 1024) {
    this.maxElementChars = maxElementChars;
  }

  push(chunk: string): string[] {
    const out: string[] = [];
    let s = chunk;
    if (!this.bomChecked && s.length > 0) {
      this.bomChecked = true;
      if (s.charCodeAt(0) === 0xfeff) s = s.slice(1);
    }

    for (let i = 0; i < s.length; i++) {
      const c = s[i]!;

      if (this.state === "before_open") {
        if (this.isWs(c)) continue;
        if (c === "[") {
          this.state = "expect_value_or_end";
          continue;
        }
        throw new SafeParseError("Malformed JSON array log file.");
      }

      if (this.state === "done") {
        if (this.isWs(c)) continue;
        throw new SafeParseError("Malformed JSON array log file.");
      }

      if (this.state === "expect_value_or_end") {
        if (this.isWs(c)) continue;
        if (c === "]") {
          this.state = "done";
          continue;
        }
        if (c === "{") {
          this.state = "in_value";
          this.depth = 1;
          this.inString = false;
          this.escaped = false;
          this.elemBuf = "{";
          continue;
        }
        throw new SafeParseError("Malformed JSON array log file.");
      }

      if (this.state === "expect_comma_or_end") {
        if (this.isWs(c)) continue;
        if (c === ",") {
          this.state = "expect_value_or_end";
          continue;
        }
        if (c === "]") {
          this.state = "done";
          continue;
        }
        throw new SafeParseError("Malformed JSON array log file.");
      }

      // state === "in_value"
      this.elemBuf += c;
      if (this.elemBuf.length > this.maxElementChars) {
        throw new SafeParseError("JSON array record exceeds maximum allowed size.");
      }

      if (this.inString) {
        if (this.escaped) {
          this.escaped = false;
        } else if (c === "\\") {
          this.escaped = true;
        } else if (c === '"') {
          this.inString = false;
        }
        continue;
      }

      if (c === '"') {
        this.inString = true;
      } else if (c === "{" || c === "[") {
        this.depth += 1;
      } else if (c === "}" || c === "]") {
        this.depth -= 1;
        if (this.depth < 0) {
          throw new SafeParseError("Malformed JSON array log file.");
        }
        if (this.depth === 0) {
          if (c !== "}") {
            throw new SafeParseError("Malformed JSON array log file.");
          }
          let compacted: string;
          try {
            compacted = JSON.stringify(JSON.parse(this.elemBuf));
          } catch {
            throw new SafeParseError("Malformed JSON array log file.");
          }
          out.push(compacted);
          this.elemBuf = "";
          this.state = "expect_comma_or_end";
        }
      }
    }

    return out;
  }

  end(): string[] {
    if (this.state !== "done") {
      throw new SafeParseError("Malformed JSON array log file.");
    }
    return [];
  }

  private isWs(c: string): boolean {
    return c === " " || c === "\t" || c === "\n" || c === "\r";
  }
}
