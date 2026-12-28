/**
 * Resolves a Vision Quest entry file into a single program by expanding its
 * top-level imports.
 *
 * Imported files are read from disk, parsed, and flattened in first-import
 * order while enforcing project-root containment, path shape, size, cycle, and
 * count limits. Parsed nodes are annotated with their original file name.
 */
import { readFile, realpath } from "node:fs/promises";
import { dirname, isAbsolute, relative, resolve, sep } from "node:path";
import type { Program, Statement } from "../ast/index.ts";
import type { SourceSpan } from "../lexer/tokens.ts";
import { parseSource } from "../parser/index.ts";

// Reports import failures with the importing file and exact source location.
/**
 * Error raised for import-resolution failures.
 *
 * The `code` identifies the failure category (for example `IMPORT_NOT_FOUND`),
 * while `sourceName` and `span` point at the importing file and location.
 */
export class VqProjectError extends Error {
  readonly code: string;
  readonly sourceName: string;
  readonly span?: SourceSpan;

  /**
   * @param code Stable failure category code.
   * @param message Human-readable description.
   * @param sourceName The importing file that triggered the failure.
   * @param span The exact source location of the failing import, when known.
   */
  constructor(code: string, message: string, sourceName: string, span?: SourceSpan) {
    super(message);
    this.name = "VqProjectError";
    this.code = code;
    this.sourceName = sourceName;
    this.span = span;
  }
}

// Carries the original file name through nested AST spans without changing node meanings.
function withSource<T>(value: T, sourceName: string): T {
  if (Array.isArray(value)) return value.map((entry: unknown) => withSource(entry, sourceName)) as T;
  if (value === null || typeof value !== "object") return value;
  const fields = value as Record<string, unknown>;
  const mapped: Record<string, unknown> = {};
  for (const [key, entry] of Object.entries(fields)) {
    mapped[key] = key === "span" && entry && typeof entry === "object"
      ? { ...(entry as object), sourceName } : withSource(entry, sourceName);
  }
  return mapped as T;
}

// Expands top-level imports once, preserving the first-import execution order.
export class VqProjectResolver {
  /**
   * Resolves an entry file and all reachable top-level imports into one program.
   *
   * @param entryPath Path to the entry `.vq` file.
   * @param projectRoot Directory that imported files must stay within;
   *   defaults to the entry file's directory.
   * @returns A single program whose body concatenates imported statements in
   *   first-import order.
   * @throws {VqProjectError} When an import is missing, outside the project
   *   root, uses an invalid path, is circular, or exceeds the size/count limits.
   */
  async resolve(entryPath: string, projectRoot?: string): Promise<Program> {
    const entry = await realpath(resolve(entryPath));
    const root = await realpath(resolve(projectRoot ?? dirname(entry)));
    const visited = new Set<string>();
    const active = new Set<string>();
    const body: Statement[] = [];

    // Resolves real paths before reading so symlinks cannot escape the project root.
    const visit = async (file: string, importer: string, span?: SourceSpan): Promise<void> => {
      let canonical: string;
      try { canonical = await realpath(file); }
      catch { throw new VqProjectError("IMPORT_NOT_FOUND", "Imported .vq file was not found", importer, span); }
      const toRoot = relative(root, canonical);
      if (toRoot === ".." || toRoot.startsWith(`..${sep}`) || isAbsolute(toRoot)) {
        throw new VqProjectError("IMPORT_OUTSIDE_ROOT", "Import is outside the project root", importer, span);
      }
      if (!canonical.endsWith(".vq")) {
        throw new VqProjectError("INVALID_IMPORT_PATH", "Import must reference a .vq file", importer, span);
      }
      if (active.has(canonical)) {
        throw new VqProjectError("CIRCULAR_IMPORT", "Circular Vision Quest import detected", importer, span);
      }
      if (visited.has(canonical)) return;
      if (visited.size >= 128) {
        throw new VqProjectError("IMPORT_LIMIT", "Maximum imported file count exceeded", importer, span);
      }
      visited.add(canonical);
      active.add(canonical);
      try {
        const source = await readFile(canonical, "utf8");
        if (Buffer.byteLength(source, "utf8") > 1024 * 1024) {
          throw new VqProjectError("IMPORT_SIZE_LIMIT", "Imported file exceeds the size limit", canonical);
        }
        const program = withSource(parseSource(source, canonical), canonical);
        for (const statement of program.body) {
          if (statement.kind !== "ImportStatement") { body.push(statement); continue; }
          const path = statement.path.value;
          if (!path.endsWith(".vq") || isAbsolute(path) || path.includes("\0") || path.includes("\\")) {
            throw new VqProjectError("INVALID_IMPORT_PATH", "Import paths must be relative .vq paths", canonical, statement.span);
          }
          await visit(resolve(dirname(canonical), path), canonical, statement.span);
        }
      } finally {
        active.delete(canonical);
      }
    };

    await visit(entry, entry);
    const first = body[0];
    const last = body[body.length - 1];
    const span: SourceSpan = first && last
      ? { start: first.span.start, end: last.span.end, sourceName: entry }
      : { start: { line: 1, column: 1, offset: 0 }, end: { line: 1, column: 1, offset: 0 }, sourceName: entry };
    return { kind: "Program", body, span };
  }
}
