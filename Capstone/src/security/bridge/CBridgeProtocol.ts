/**
 * Implements the line-based protocol used by generated native C programs to
 * submit security check requests and receive results over stdio.
 */
import type { SecurityCheckExecutor, SecurityCheckRequest } from "../../language/interpreter/Interpreter.ts";
import type { ConfigRuntimeValue, SecurityCheckResult } from "../../language/runtime/RuntimeEnvironment.ts";

// Encodes bridge values without exposing configuration fields in diagnostics.
const hex = (value: string): string => Buffer.from(value, "utf8").toString("hex");
const nullable = (value: string | null | undefined): string => value == null ? "~" : `h${hex(value)}`;

function decode(value: string): string {
  if (value.length > 16384 || value.length % 2 || !/^[a-f0-9]*$/.test(value)) throw new Error("INVALID_HEX");
  const buffer = Buffer.from(value, "hex");
  if (buffer.includes(0) || new TextDecoder("utf-8", { fatal: true }).decode(buffer).length > 8192) {
    throw new Error("INVALID_TEXT");
  }
  return buffer.toString("utf8");
}

interface PendingRequest {
  readonly version: "VQ1" | "VQ2";
  readonly name: string;
  readonly verifierId: string;
  readonly source?: string;
  readonly target?: string;
  readonly options: Record<string, ConfigRuntimeValue>;
  readonly expectations: Record<string, ConfigRuntimeValue>;
}

/**
 * Validates, bounds, and reconstructs security check requests produced by a
 * native C runtime, then serializes the executor's result.
 */
export class CBridgeProtocol {
  private request: PendingRequest | null = null;
  private list: { section: "O" | "E"; key: string; values: (bigint | boolean | string)[] } | null = null;
  private fields = 0;

  /**
   * Handles one protocol line and returns any response to send back to the
   * child process. Errors are converted into an `ERROR` response.
   *
   * @param line One decoded protocol line without the leading sentinel.
   * @param executor The trusted executor that runs completed requests.
   * @returns The response text, or an empty string when more input is needed.
   */
  async accept(line: string, executor: SecurityCheckExecutor): Promise<string> {
    const version = line.startsWith("VQ2|") ? "VQ2" : "VQ1";
    try { return await this.handle(line, executor); }
    catch (error) {
      this.request = null;
      this.list = null;
      const code = error instanceof Error && /^[A-Z_]{3,40}$/.test(error.message) ? error.message : "EXECUTION_ERROR";
      return `${version}|ERROR|${code}\n`;
    }
  }

  private async handle(line: string, executor: SecurityCheckExecutor): Promise<string> {
    if (line.length > 20000) throw new Error("REQUEST_LIMIT");
    const parts = line.split("|");
    const version = parts.shift();
    if (version !== "VQ1" && version !== "VQ2") throw new Error("INVALID_PROTOCOL");
    if (this.request && this.request.version !== version) throw new Error("INVALID_PROTOCOL");
    const command = parts.shift();
    if (command === "BEGIN" && parts.length === 4 && !this.request) {
      const [name, verifier, source, target] = parts;
      this.fields = 0;
      this.request = {
        version, name: decode(name!), verifierId: decode(verifier!),
        ...(source !== "~" ? { source: decode(source!) } : {}),
        ...(target !== "~" ? { target: decode(target!) } : {}),
        options: Object.create(null), expectations: Object.create(null),
      };
      return "";
    }
    if (!this.request || ++this.fields > 256) throw new Error("INVALID_REQUEST");
    if (command === "LIST" && parts.length === 2 && !this.list) {
      const section = this.section(parts[0]!);
      const key = decode(parts[1]!);
      if (Object.hasOwn(this.fieldsFor(section), key)) throw new Error("DUPLICATE_FIELD");
      this.list = { section, key, values: [] };
      return "";
    }
    if (command === "ENDLIST" && parts.length === 0 && this.list) {
      this.fieldsFor(this.list.section)[this.list.key] = Object.freeze(this.list.values);
      this.list = null;
      return "";
    }
    if (command === "FIELD" && parts.length === 4) {
      const [section, key, type, value] = parts as [string, string, string, string];
      const scalar = this.scalar(type, value);
      if (this.list) {
        if (section !== "L" || key !== "-" || this.list.values.length >= 128) throw new Error("INVALID_LIST");
        this.list.values.push(scalar);
      } else {
        const destination = this.fieldsFor(this.section(section));
        const name = decode(key);
        if (Object.hasOwn(destination, name)) throw new Error("DUPLICATE_FIELD");
        destination[name] = scalar;
      }
      return "";
    }
    if (command === "RUN" && parts.length === 0 && !this.list) {
      const request: SecurityCheckRequest = Object.freeze({
        name: this.request.name, verifierId: this.request.verifierId,
        ...(this.request.source === undefined ? {} : { source: this.request.source }),
        ...(this.request.target === undefined ? {} : { target: this.request.target }),
        options: Object.freeze(this.request.options),
        expectations: Object.freeze(this.request.expectations),
      });
      this.request = null;
      const result = await executor.execute(request);
      return this.response(result, version);
    }
    throw new Error("INVALID_REQUEST");
  }

  private section(value: string): "O" | "E" {
    if (value === "O" || value === "E") return value;
    throw new Error("INVALID_SECTION");
  }

  private fieldsFor(section: "O" | "E"): Record<string, ConfigRuntimeValue> {
    if (!this.request) throw new Error("INVALID_REQUEST");
    return section === "O" ? this.request.options : this.request.expectations;
  }

  private scalar(type: string, value: string): bigint | boolean | string {
    if (type === "S") return decode(value);
    if (type === "B" && (value === "1" || value === "0")) return value === "1";
    if (type === "I" && /^-?[0-9]{1,20}$/.test(value)) return BigInt(value);
    throw new Error("INVALID_VALUE");
  }

  // Carries report provenance and evidence references alongside the verified status.
  private response(result: SecurityCheckResult, version: "VQ1" | "VQ2"): string {
    if (!result || !["PASS", "FAIL", "WARNING", "NOT_VERIFIED", "NOT_APPLICABLE"].includes(result.status) ||
      typeof result.id !== "string" || !result.id || typeof result.findings_count !== "bigint" ||
      result.findings_count < 0n || (result.severity !== null && typeof result.severity !== "string") ||
      !Array.isArray(result.evidence) || result.evidence.length > 64 ||
      result.evidence.some((item) => typeof item !== "string") ||
      (result.status === "PASS" && result.evidence.length === 0)) throw new Error("INVALID_SECURITY_RESULT");
    // Preserve the original protocol for already compiled C programs.
    if (version === "VQ1") {
      // Legacy native programs cannot represent historical provenance safely.
      if (result.origin === "SNAPSHOT") throw new Error("SNAPSHOT_PROTOCOL_UNSUPPORTED");
      const fields = ["VQ1", "RESULT", hex(result.id), result.status, result.findings_count.toString(),
        nullable(result.severity), nullable(result.reason), result.evidence.length];
      return `${fields.join("|")}\n${result.evidence.map((value) => `VQ1|EVIDENCE|${hex(value)}\n`).join("")}VQ1|DONE\n`;
    }
    const origin = result.origin ?? "LIVE";
    if (origin !== "LIVE" && origin !== "SNAPSHOT") throw new Error("INVALID_PROVENANCE");
    if (origin === "SNAPSHOT" && (!result.analysisId ||
      !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(result.analysisId))) {
      throw new Error("INVALID_ANALYSIS_ID");
    }
    if (origin === "LIVE" && result.analysisId !== undefined) throw new Error("INVALID_PROVENANCE");
    const refs = result.evidenceRefs ?? [];
    if (!Array.isArray(refs) || refs.length > 128 ||
      refs.some((ref) => typeof ref !== "string" || !/^[a-zA-Z0-9:_-]{1,160}$/.test(ref))) {
      throw new Error("INVALID_EVIDENCE_REFS");
    }
    const findings = result.findings?.map((finding) => finding.id) ?? [];
    if (findings.length > 128 || findings.some((id) =>
      typeof id !== "string" || !/^[a-zA-Z0-9:_-]{1,160}$/.test(id))) {
      throw new Error("INVALID_FINDING_REFS");
    }
    const executionStatus = result.executionStatus ?? (result.status === "NOT_VERIFIED" ? "INCOMPLETE" :
      result.status === "NOT_APPLICABLE" ? "SKIPPED" : "COMPLETED");
    if (!["COMPLETED", "INCOMPLETE", "SKIPPED"].includes(executionStatus)) {
      throw new Error("INVALID_EXECUTION_STATUS");
    }
    const fields = ["VQ2", "RESULT", hex(result.id), result.status, result.findings_count.toString(),
      nullable(result.severity), nullable(result.reason), result.evidence.length,
      origin, nullable(result.analysisId), refs.length, findings.length, executionStatus];
    return `${fields.join("|")}\n${result.evidence.map((value) =>
      `VQ2|EVIDENCE|${hex(value)}\n`).join("")}${refs.map((ref) =>
      `VQ2|REFERENCE|${hex(ref)}\n`).join("")}${findings.map((id) =>
      `VQ2|FINDING|${hex(id)}\n`).join("")}VQ2|DONE\n`;
  }
}
