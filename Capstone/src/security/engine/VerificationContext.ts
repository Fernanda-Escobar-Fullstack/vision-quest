/**
 * Gives each security check isolated, bounded access to project files, approved
 * local HTTP/TLS endpoints, test identities, and an optional external analyzer.
 */
import { connect as tlsConnect } from "node:tls";
import type { SecurityCheckRequest } from "../../language/interpreter/Interpreter.ts";
import type { SecurityEvidenceSummary } from "../../language/runtime/RuntimeEnvironment.ts";
import { VerificationUnavailable } from "./VerificationErrors.ts";
import { ProjectFileReader } from "./ProjectFileReader.ts";
export { VerificationUnavailable } from "./VerificationErrors.ts";
export type { VerificationReason } from "./VerificationErrors.ts";

/** Execution surface available to a verifier. */
export type VerificationMode = "files" | "http" | "files-and-http";

/** A securely configured, authorized identity used by endpoint verifiers. */
export interface TestIdentity {
  readonly username: string;
  readonly password?: string;
  readonly invalidPassword?: string;
  readonly sessionCookie?: string;
  readonly protectedPath?: string;
  readonly mfaPendingCookie?: string;
  readonly mfaCompleteCookie?: string;
  readonly recoveryUnknownUser?: string;
  readonly recoveryToken?: string;
  readonly recoveryRedeemPath?: string;
  readonly allowRecoveryRequests?: boolean;
  /** Role used only for local API tests. */
  readonly role?: string;
}

/** Bounds applied to file reads, HTTP requests, concurrency, and execution time. */
export interface VerificationLimits {
  readonly maxFiles?: number;
  readonly maxFileBytes?: number;
  readonly maxTotalBytes?: number;
  readonly maxRequests?: number;
  readonly requestTimeoutMs?: number;
  readonly executionTimeoutMs?: number;
  readonly maxConcurrent?: number;
}

/** Input handed to an external static analyzer. */
export interface ExternalStaticAnalyzerInput {
  readonly files: readonly ProjectTextFile[];
  readonly languages: readonly string[];
  readonly signal: AbortSignal;
}

/**
 * The host must explicitly provide an external analyzer; the engine never runs
 * shell commands.
 */
export type ExternalStaticAnalyzer = (input: ExternalStaticAnalyzerInput) => Promise<unknown>;

/** Configuration shared by the engine and the verification context. */
export interface VerificationSettings {
  readonly projectRoot?: string;
  readonly staticAnalyzer?: ExternalStaticAnalyzer;
  readonly allowHttp?: boolean;
  readonly allowedOrigins?: readonly string[];
  readonly testIdentities?: Readonly<Record<string, TestIdentity>>;
  readonly limits?: VerificationLimits;
}

/** A project text file identified by a root-relative path. */
export interface ProjectTextFile {
  readonly path: string;
  readonly content: string;
}

/** Observed TLS connection details. */
export interface TlsDetails {
  readonly protocol: string;
  readonly authorized: boolean;
  readonly validFrom: string;
  readonly validTo: string;
}

/** A bounded HTTP observation captured from an approved local endpoint. */
export interface HttpObservation {
  readonly status: number;
  readonly body: string;
  readonly setCookies: readonly string[];
  readonly headers: Readonly<Record<string, string>>;
}

function limit(value: number | undefined, fallback: number): number {
  const number = value ?? fallback;
  if (!Number.isSafeInteger(number) || number < 1) throw new RangeError("Invalid verifier execution limit");
  return number;
}

/**
 * Restricts each check to its own limited file and HTTP access and records the
 * activity it actually performed.
 */
export class VerificationContext {
  readonly mode: VerificationMode;
  readonly signal: AbortSignal;
  private readonly settings: VerificationSettings;
  private readonly limits: Required<VerificationLimits>;
  private readonly request: SecurityCheckRequest;
  private requests = 0;
  private activeRequests = 0;
  private readonly projectFileReader: ProjectFileReader;
  private responses: number[] = [];
  private tlsProtocols: string[] = [];
  private externalRuns = 0;

  /**
   * Resolves and validates all limits and prepares the scoped file reader.
   *
   * @param request The security check request being executed.
   * @param mode The access surface permitted for this check.
   * @param settings Verification settings and credentials.
   * @param signal Abort signal controlling the check.
   * @throws {RangeError} When a configured limit is not a positive safe integer.
   */
  constructor(request: SecurityCheckRequest, mode: VerificationMode, settings: VerificationSettings, signal: AbortSignal) {
    this.request = request;
    this.mode = mode;
    this.settings = settings;
    this.signal = signal;
    this.limits = {
      maxFiles: limit(settings.limits?.maxFiles, 200),
      maxFileBytes: limit(settings.limits?.maxFileBytes, 1024 * 1024),
      maxTotalBytes: limit(settings.limits?.maxTotalBytes, 5 * 1024 * 1024),
      maxRequests: limit(settings.limits?.maxRequests, 10),
      requestTimeoutMs: limit(settings.limits?.requestTimeoutMs, 3000),
      executionTimeoutMs: limit(settings.limits?.executionTimeoutMs, 10000),
      maxConcurrent: limit(settings.limits?.maxConcurrent, 1),
    };
    this.projectFileReader = new ProjectFileReader(settings, this.limits, signal);
  }

  /** Maximum number of HTTP requests allowed for this check. */
  get maxRequests(): number { return this.limits.maxRequests; }

  /**
   * Reports the activity actually attested by this context.
   *
   * @returns Frozen summaries of file, HTTP, TLS, and external-analyzer activity.
   */
  evidenceSummary(): readonly SecurityEvidenceSummary[] {
    const items: SecurityEvidenceSummary[] = [];
    if (this.projectFileReader.fileCount > 0) items.push({ kind: "file-scan",
      note: `Read ${this.projectFileReader.fileCount} authorized project file(s), up to ${this.projectFileReader.bytesRead} bytes.` });
    if (this.responses.length) items.push({ kind: "http",
      note: `Observed ${this.responses.length} local HTTP response(s); status codes: ${this.responses.join(", ")}.` });
    if (this.tlsProtocols.length) items.push({ kind: "tls",
      note: `Observed ${this.tlsProtocols.length} local TLS handshake(s); protocols: ${this.tlsProtocols.join(", ")}.` });
    if (this.externalRuns) items.push({ kind: "tool",
      note: `Received ${this.externalRuns} external static analyzer result set(s); claims need independent confirmation.` });
    return Object.freeze(items);
  }

  /**
   * Runs the host-provided external static analyzer, if one is configured.
   *
   * @param files Project files to analyze.
   * @param languages Languages selected for analysis.
   * @returns The analyzer's raw output.
   * @throws {VerificationUnavailable} When no analyzer is configured, the check
   * is aborted, or the analyzer fails.
   */
  async analyzeStatic(files: readonly ProjectTextFile[], languages: readonly string[]): Promise<unknown> {
    if (!this.settings.staticAnalyzer) throw new VerificationUnavailable("UNSUPPORTED_FLOW");
    if (this.signal.aborted) throw new VerificationUnavailable("TIMEOUT");
    try {
      const output = await this.settings.staticAnalyzer({ files, languages, signal: this.signal });
      if (this.signal.aborted) throw new VerificationUnavailable("TIMEOUT");
      this.externalRuns++;
      return output;
    } catch (error) {
      if (error instanceof VerificationUnavailable) throw error;
      throw new VerificationUnavailable("ADAPTER_ERROR");
    }
  }

  /** Whether an external static analyzer was provided. */
  get hasStaticAnalyzer(): boolean { return this.settings.staticAnalyzer !== undefined; }

  /**
   * Resolves a configured test identity by alias.
   *
   * @param alias Reference name declared in the check.
   * @returns The authorized test identity.
   * @throws {VerificationUnavailable} When the alias is unknown, the identity has
   * no username, or no test identities are configured.
   */
  identity(alias: string): TestIdentity {
    // A name inside a .vq file is only a reference, never the password.
    const identity = Object.hasOwn(this.settings.testIdentities ?? {}, alias)
      ? this.settings.testIdentities?.[alias] : undefined;
    if (!identity || !identity.username.trim()) throw new VerificationUnavailable("MISSING_TEST_IDENTITY");
    return identity;
  }

  /**
   * Reads scoped project files, delegating to the dedicated file reader.
   *
   * @param source Project-relative path; defaults to the request source.
   * @returns The authorized project files.
   * @throws {VerificationUnavailable} When the check is HTTP-only or the read is
   * unavailable or out of scope.
   */
  async projectFiles(source = this.request.source): Promise<readonly ProjectTextFile[]> {
    if (this.mode === "http") throw new VerificationUnavailable("OUT_OF_SCOPE");
    return this.projectFileReader.read(source);
  }

  /**
   * Reads TLS metadata from an approved local HTTPS endpoint only.
   *
   * @param target HTTPS URL; defaults to the request target.
   * @returns The observed TLS details.
   * @throws {VerificationUnavailable} When networking is disabled, the target is
   * not an allowed local origin, request limits are reached, or the handshake
   * times out or yields insufficient evidence.
   */
  async tlsDetails(target = this.request.target): Promise<TlsDetails> {
    if (this.mode === "files" || !this.settings.allowHttp || !target) throw new VerificationUnavailable("NETWORK_DISABLED");
    let url: URL;
    try { url = new URL(target); } catch { throw new VerificationUnavailable("OUT_OF_SCOPE"); }
    if (url.protocol !== "https:" || !["localhost", "127.0.0.1", "[::1]"].includes(url.hostname) ||
      !(this.settings.allowedOrigins ?? []).includes(url.origin) || url.username || url.password) {
      throw new VerificationUnavailable("OUT_OF_SCOPE");
    }
    if (this.requests >= this.limits.maxRequests || this.activeRequests >= this.limits.maxConcurrent) {
      throw new VerificationUnavailable("REQUEST_LIMIT");
    }
    this.requests++;
    this.activeRequests++;
    try {
      return await new Promise<TlsDetails>((resolvePromise, reject) => {
        const socket = tlsConnect({ host: url.hostname === "localhost" ? "127.0.0.1" : url.hostname.replace(/[\[\]]/g, ""),
          port: Number(url.port || 443), servername: url.hostname === "localhost" ? "localhost" : undefined,
          rejectUnauthorized: false });
        const cleanup = () => { clearTimeout(timer); this.signal.removeEventListener("abort", abort); socket.destroy(); };
        const fail = () => { cleanup(); reject(new VerificationUnavailable("INSUFFICIENT_EVIDENCE")); };
        const abort = () => { cleanup(); reject(new VerificationUnavailable("TIMEOUT")); };
        const timer = setTimeout(abort, this.limits.requestTimeoutMs);
        socket.once("error", fail);
        this.signal.addEventListener("abort", abort, { once: true });
        socket.once("secureConnect", () => {
          const cert = socket.getPeerCertificate();
          const protocol = socket.getProtocol();
          const details = cert && protocol ? {
            protocol, authorized: socket.authorized,
            validFrom: cert.valid_from ?? "", validTo: cert.valid_to ?? "",
          } : undefined;
          cleanup();
          if (details) { this.tlsProtocols.push(details.protocol); resolvePromise(Object.freeze(details)); }
          else reject(new VerificationUnavailable("INSUFFICIENT_EVIDENCE"));
        });
      });
    } finally { this.activeRequests--; }
  }

  /**
   * Performs a bounded HTTP request against an approved local test origin and
   * returns a small, sanitized observation.
   *
   * @param target Target URL; defaults to the request target.
   * @param init Optional method, headers, and body for the request.
   * @returns The observed status, bounded body, cookies, and selected headers.
   * @throws {VerificationUnavailable} When networking is disabled, the target is
   * out of scope, request limits are reached, the response exceeds the size
   * limit, or the request times out or fails.
   */
  async http(target = this.request.target, init: { method?: string; headers?: Record<string, string>; body?: string; timeoutMs?: number } = {}): Promise<HttpObservation> {
    if (this.mode === "files") throw new VerificationUnavailable("OUT_OF_SCOPE");
    if (!this.settings.allowHttp) throw new VerificationUnavailable("NETWORK_DISABLED");
    if (!target) throw new VerificationUnavailable("OUT_OF_SCOPE");
    let url: URL;
    try { url = new URL(target); }
    catch { throw new VerificationUnavailable("OUT_OF_SCOPE"); }
    // Only explicitly allowed local test servers can receive requests.
    if (url.protocol !== "http:" && url.protocol !== "https:") throw new VerificationUnavailable("OUT_OF_SCOPE");
    if (!(["localhost", "127.0.0.1", "[::1]"].includes(url.hostname)) || url.username || url.password ||
      !(this.settings.allowedOrigins ?? []).includes(url.origin)) {
      throw new VerificationUnavailable("OUT_OF_SCOPE");
    }
    if (this.requests >= this.limits.maxRequests || this.activeRequests >= this.limits.maxConcurrent) {
      throw new VerificationUnavailable("REQUEST_LIMIT");
    }
    this.requests++;
    this.activeRequests++;
    const controller = new AbortController();
    const onAbort = () => controller.abort();
    this.signal.addEventListener("abort", onAbort, { once: true });
    const requestTimeout = init.timeoutMs === undefined ? this.limits.requestTimeoutMs : Math.min(this.limits.requestTimeoutMs, limit(init.timeoutMs, this.limits.requestTimeoutMs));
    const timer = setTimeout(() => controller.abort(), requestTimeout);
    try {
      const response = await fetch(url, {
        method: init.method ?? "GET", headers: init.headers, body: init.body,
        redirect: "manual", cache: "no-store", credentials: "omit", signal: controller.signal,
      });
      const size = Number(response.headers.get("content-length") ?? "0");
      if (size > 4096) throw new VerificationUnavailable("SCAN_LIMIT");
      // Read only a small bounded response body; do not buffer an unknown stream.
      let body = "";
      if (response.body) {
        const reader = response.body.getReader();
        const decoder = new TextDecoder();
        let received = 0;
        try {
          while (true) {
            const next = await reader.read();
            if (next.done) break;
            received += next.value.byteLength;
            if (received > 4096) throw new VerificationUnavailable("SCAN_LIMIT");
            body += decoder.decode(next.value, { stream: true });
          }
          body += decoder.decode();
        } finally { await reader.cancel().catch(() => {}); }
      }
      this.responses.push(response.status);
      return Object.freeze({
        status: response.status, body,
        setCookies: Object.freeze(response.headers.getSetCookie()),
        headers: Object.freeze(Object.fromEntries([
          "location", "content-type", "allow", "strict-transport-security", "content-security-policy",
          "x-content-type-options", "x-frame-options", "referrer-policy", "cache-control",
          "access-control-allow-origin", "server", "x-powered-by",
        ].map((header) => [header, response.headers.get(header) ?? ""]))),
      });
    } catch (error) {
      if (error instanceof VerificationUnavailable) throw error;
      if (controller.signal.aborted) throw new VerificationUnavailable("TIMEOUT");
      throw new VerificationUnavailable("INSUFFICIENT_EVIDENCE");
    } finally {
      clearTimeout(timer);
      this.signal.removeEventListener("abort", onAbort);
      this.activeRequests--;
    }
  }
}
