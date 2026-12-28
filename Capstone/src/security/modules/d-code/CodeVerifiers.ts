/**
 * Code module verifiers: bounded local source-pattern scanning for common
 * injection, validation, CORS, disclosure, and upload weaknesses, with optional
 * validation of external static-analyzer findings.
 */
import type { SecurityVerifier } from "../../engine/SecurityEngine.ts";
import { VerificationUnavailable, type ProjectTextFile, type VerificationContext } from "../../engine/VerificationContext.ts";
import type { SecurityCheckRequest } from "../../../language/interpreter/Interpreter.ts";
import type { SecurityCheckResult, SecurityFinding } from "../../../language/runtime/RuntimeEnvironment.ts";
import { flag, listOption, location, result } from "../../engine/VerifierHelpers.ts";

const IDS = ["sql_injection", "xss", "command_injection", "cors", "static_analysis"] as const;
const RULES = ["sql_injection", "xss", "command_injection", "input_validation", "cors", "error_disclosure", "file_uploads"] as const;
type Rule = typeof RULES[number];
type SourceFinding = { path: string; line: number; rule: string; severity: "LOW" | "MEDIUM" | "HIGH" | "CRITICAL"; confidence: "suspected" | "confirmed" };

const EXT: Readonly<Record<string, RegExp>> = {
  javascript: /\.(?:js|jsx|mjs|cjs)$/, typescript: /\.(?:ts|tsx|mts|cts)$/,
  python: /\.py$/, java: /\.java$/, php: /\.php$/,
};
const SOURCE = String.raw`(?:req(?:uest)?\.(?:body|query|params)|request\.(?:args|form|json|GET|POST)|\$_(?:GET|POST|REQUEST))`;
const jsSource = new RegExp(SOURCE, "i");
const sinks: Readonly<Record<Rule, readonly RegExp[]>> = {
  sql_injection: [
    /\b(?:query|execute|raw)\s*\(\s*`[^`]{0,400}\$\{[^}]+\}/i,
    /\b(?:query|execute|raw)\s*\(\s*['"][^'"\n]{0,240}['"]\s*\+/i,
    /\b(?:query|execute|raw)\s*\(\s*f['"][^'"\n]*\{[^}]+\}/i,
  ],
  xss: [/(?:\.innerHTML|\.outerHTML)\s*=\s*(?!['"`])[^;]{1,240}/i,
    /dangerouslySetInnerHTML\s*=\s*\{\s*\{/i,
    /render_template_string\s*\(\s*f?['"][^'"\n]*\{/i],
  command_injection: [/\b(?:exec|execSync|system|popen|shell_exec)\s*\(\s*`[^`]*\$\{[^}]+\}/i,
    /\b(?:exec|execSync|system|popen|shell_exec)\s*\([^)]{0,240}\+/i,
    /\bsubprocess\.(?:run|Popen|call)\s*\([^)]{0,240}shell\s*=\s*True/i],
  input_validation: [new RegExp(String.raw`\b(?:query|execute|eval|exec|system)\s*\([^)]{0,240}\b${SOURCE}`, "i")],
  cors: [/\bAccess-Control-Allow-Origin\b[^\n]{0,120}\*/i,
    /\bcors\s*\(\s*\{[^}]{0,180}origin\s*:\s*['"`]\*['"`]/i],
  error_disclosure: [/\b(?:res|response)\.(?:send|json)\s*\(\s*(?:err(?:or)?\.stack|traceback)/i,
    /\b(?:debug|stacktrace)\s*:\s*true\b/i,
    /\b(?:app\.run)\s*\([^)]{0,120}debug\s*=\s*True/i],
  file_uploads: [/\b(?:originalname|filename)\b[^;]{0,230}\b(?:writeFile|createWriteStream|join)\s*\(/i,
    /\b(?:upload|multer)\s*\([^\n]{0,160}fileFilter\s*:\s*null/i],
};

/**
 * Validates and normalizes finding records returned by an external static
 * analyzer. External findings are untrusted input, so "confirmed" labels are
 * downgraded to "suspected" and out-of-range fields cause a failure.
 *
 * @param input Raw analyzer output.
 * @returns The normalized, bounded findings.
 * @throws {VerificationUnavailable} When the output is malformed or exceeds limits.
 */
export function normalizeStaticFindings(input: unknown): readonly SourceFinding[] {
  if (!Array.isArray(input) || input.length > 500) throw new VerificationUnavailable("INCOMPLETE_RESULT");
  return input.map((entry): SourceFinding => {
    if (!entry || typeof entry !== "object") throw new VerificationUnavailable("INCOMPLETE_RESULT");
    const finding = entry as Record<string, unknown>;
    if (typeof finding.path !== "string" || finding.path.length > 160 || !/^[a-zA-Z0-9_.\/-]+$/.test(finding.path) ||
      finding.path.startsWith("/") || finding.path.split("/").includes("..") || typeof finding.line !== "number" ||
      !Number.isSafeInteger(finding.line) || finding.line < 1 || typeof finding.rule !== "string" ||
      !RULES.includes(finding.rule as Rule) || finding.rule === "static_analysis" ||
      !["LOW", "MEDIUM", "HIGH", "CRITICAL"].includes(finding.severity as string) ||
      !["suspected", "confirmed"].includes(finding.confidence as string)) {
      throw new VerificationUnavailable("INCOMPLETE_RESULT");
    }
    // A tool's "confirmed" label alone cannot prove exploitability.
    return { path: finding.path, line: finding.line, rule: finding.rule,
      severity: finding.severity as SourceFinding["severity"], confidence: "suspected" };
  });
}

// Find direct taint assignments without pretending to perform full program analysis.
function taintedNames(content: string): readonly string[] {
  const names = new Set<string>();
  const pattern = new RegExp(String.raw`\b(?:const|let|var)\s+([a-zA-Z_$][\w$]*)\s*=\s*${SOURCE}`, "gi");
  for (const match of content.matchAll(pattern)) names.add(match[1]!);
  return [...names].slice(0, 100);
}

function staticFindings(files: readonly ProjectTextFile[], selected: readonly Rule[]): SourceFinding[] {
  const findings: SourceFinding[] = [];
  const seen = new Set<string>();
  for (const file of files) {
    // Remove block comments but keep newlines for accurate source locations.
    const withoutComments = file.content.replace(/\/\*[\s\S]*?\*\//g,
      (comment) => comment.replace(/[^\r\n]/g, " "));
    const text = withoutComments.split(/\r?\n/);
    const tainted = taintedNames(withoutComments);
    for (let index = 0; index < text.length; index++) {
      // Inspect short multi-line windows, but never log the source content.
      const window = text.slice(index, index + 5).join("\n").slice(0, 1500);
      if (/^\s*(?:\/\/|#|\*)/.test(text[index] ?? "")) continue;
      for (const kind of selected) {
        const patterns = sinks[kind];
        let hitLine: number | undefined;
        for (const pattern of patterns) {
          const match = window.match(pattern);
          if (!match) continue;
          if (["sql_injection", "xss", "command_injection", "input_validation"].includes(kind)) {
            const snippet = window.slice(match.index, (match.index ?? 0) + match[0].length);
            if (!jsSource.test(snippet) && !tainted.some((name) => new RegExp(`\\b${name}\\b`).test(snippet)) &&
              !(kind === "xss" && /dangerouslySetInnerHTML/.test(snippet)) &&
              !(kind === "command_injection" && /shell\s*=\s*True/i.test(snippet))) continue;
          }
          hitLine = index + window.slice(0, match.index ?? 0).split("\n").length;
          break;
        }
        // Catch a user-controlled variable passed to a query on a later line.
        if (hitLine === undefined && ["sql_injection", "command_injection"].includes(kind) && tainted.length) {
          const sink = kind === "sql_injection" ? /\b(?:query|execute|raw)\s*\(/ : /\b(?:exec|execSync|system|popen)\s*\(/;
          const match = window.match(sink);
          if (match && /\+|\$\{|f['"]/.test(window) &&
              tainted.some((name) => new RegExp(`\\b${name}\\b`).test(window))) {
            hitLine = index + window.slice(0, match.index ?? 0).split("\n").length;
          }
        }
        if (hitLine === undefined) continue;
        if (/^\s*(?:\/\/|#|\*)/.test(text[hitLine - 1] ?? "")) continue;
        const key = `${file.path}:${hitLine}:${kind}`;
        if (seen.has(key)) continue;
        seen.add(key);
        findings.push({ path: file.path, line: hitLine, rule: kind, severity: "MEDIUM", confidence: "suspected" });
        if (findings.length >= 500) throw new VerificationUnavailable("SCAN_LIMIT");
      }
    }
  }
  return findings;
}

async function scan(request: SecurityCheckRequest, context: VerificationContext): Promise<SecurityCheckResult> {
  const languages = listOption(request, "languages") ?? [];
  const extensions = languages.map((name) => EXT[name.toLowerCase()]);
  if (!extensions.length || extensions.some((item) => !item)) throw new VerificationUnavailable("UNSUPPORTED_FLOW");
  const files = (await context.projectFiles()).filter((file) => extensions.some((ext) => ext!.test(file.path)));
  if (!files.length) throw new VerificationUnavailable("INSUFFICIENT_EVIDENCE");
  const selected: readonly Rule[] = request.verifierId === "code.static_analysis"
    ? (Object.keys(sinks) as Rule[]).filter((kind) => flag(request, kind)) : [request.verifierId.split(".")[1] as Rule];
  if (!selected.length) throw new VerificationUnavailable("UNSUPPORTED_FLOW");
  const findings = staticFindings(files, selected);

  // An external analyzer is opt-in. Validate its file scope and line numbers.
  if (request.verifierId === "code.static_analysis" && context.hasStaticAnalyzer) {
    const external = normalizeStaticFindings(await context.analyzeStatic(files, languages));
    for (const finding of external) {
      const file = files.find((item) => item.path === finding.path);
      if (!file || finding.line > file.content.split(/\r?\n/).length || !selected.includes(finding.rule as Rule)) {
        throw new VerificationUnavailable("INCOMPLETE_RESULT");
      }
      if (!findings.some((item) => item.path === finding.path && item.line === finding.line && item.rule === finding.rule)) {
        findings.push(finding);
      }
    }
  }

  const details: SecurityFinding[] = findings.slice(0, 100).map((finding, index) => ({
    id: `source-${index + 1}`, severity: finding.severity,
    explanation: `Suspected ${finding.rule.replaceAll("_", " ")} pattern; exploitability not established.`,
    evidenceRefs: [],
  }));
  const evidence = [
    `Searched ${files.length} supported source files using ${selected.length} bounded local rules`,
    ...findings.slice(0, 100).map((item) => location({ path: item.path, content: "" }, item.line,
      `Potential ${item.rule}; not confirmed exploitable`)),
  ];
  // A clean pattern scan is incomplete evidence, not proof of safe code.
  const status = findings.length ? "WARNING" : "NOT_VERIFIED";
  return { ...result(request, status, evidence, { critical_findings: BigInt(findings.filter(item => item.severity === "CRITICAL").length), high_findings: BigInt(findings.filter(item => item.severity === "HIGH").length) }, findings.length,
    findings.length ? "MEDIUM" : null), findings: details,
    ...(findings.length ? {} : { reason: "INSUFFICIENT_EVIDENCE" }),
  };
}

/**
 * Creates the five code verifier adapters keyed by canonical verifier ID.
 * A clean scan is reported as `NOT_VERIFIED` rather than as proof of safe code.
 *
 * @returns A read-only record mapping `code.*` IDs to verifier adapters.
 */
export function createCodeVerifiers(): Readonly<Record<string, SecurityVerifier>> {
  return Object.fromEntries(IDS.map((name) => [`code.${name}`, {
    execute: (r: SecurityCheckRequest, _contract: unknown, c: VerificationContext) => scan(r, c),
  }]));
}
