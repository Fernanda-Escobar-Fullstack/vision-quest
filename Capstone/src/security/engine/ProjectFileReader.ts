/**
 * Provides restricted, bounded read access to files inside a declared project
 * root, rejecting symlinks, protected paths, and anything outside the scope.
 */
import { constants } from "node:fs";
import { lstat, open, readdir, realpath } from "node:fs/promises";
import { isAbsolute, relative, resolve, sep } from "node:path";
import { VerificationUnavailable } from "./VerificationErrors.ts";
import type { ProjectTextFile, VerificationLimits, VerificationSettings } from "./VerificationContext.ts";

function isInside(root: string, file: string): boolean {
  const rel = relative(root, file);
  return rel === "" || (rel !== ".." && !rel.startsWith(`..${sep}`) && !isAbsolute(rel));
}

function protectedPath(path: string): boolean {
  return path.split(/[\\/]/).some((segment) => [".git", "node_modules", ".visionquest"].includes(segment));
}

/**
 * Reads authorized project files without following symlinks or exceeding the
 * configured scan limits.
 */
export class ProjectFileReader {
  private readonly settings: VerificationSettings;
  private readonly limits: Required<VerificationLimits>;
  private readonly signal: AbortSignal;
  private files = 0;
  private bytes = 0;

  /**
   * Retains read counters across calls so file and byte totals remain accurate.
   *
   * @param settings Verification settings containing the project root.
   * @param limits Fully resolved scan limits.
   * @param signal Abort signal used to stop long scans.
   */
  constructor(settings: VerificationSettings, limits: Required<VerificationLimits>, signal: AbortSignal) {
    this.settings = settings;
    this.limits = limits;
    this.signal = signal;
  }

  /** Number of files read so far. */
  get fileCount(): number { return this.files; }

  /** Number of bytes read so far. */
  get bytesRead(): number { return this.bytes; }

  /**
   * Reads a file or directory subtree under the project root, skipping binary
   * files and any protected or symlinked entries.
   *
   * @param source Project-relative path to read.
   * @returns The collected text files, frozen in read order.
   * @throws {VerificationUnavailable} When the project root is missing, the path
   * is out of scope or unreadable, a scan limit is exceeded, the scan is
   * aborted, or no readable files are found.
   */
  async read(source: string | undefined): Promise<readonly ProjectTextFile[]> {
    if (!this.settings.projectRoot) throw new VerificationUnavailable("PROJECT_ROOT_REQUIRED");
    if (!source || isAbsolute(source) || protectedPath(source)) throw new VerificationUnavailable("OUT_OF_SCOPE");
    const root = await realpath(this.settings.projectRoot).catch(() => { throw new VerificationUnavailable("UNREADABLE_SOURCE"); });
    const target = resolve(root, source);
    if (!isInside(root, target)) throw new VerificationUnavailable("OUT_OF_SCOPE");
    const targetReal = await realpath(target).catch(() => { throw new VerificationUnavailable("UNREADABLE_SOURCE"); });
    if (!isInside(root, targetReal) || protectedPath(relative(root, targetReal))) {
      throw new VerificationUnavailable("OUT_OF_SCOPE");
    }
    const entries: ProjectTextFile[] = [];
    const visit = async (file: string): Promise<void> => {
      if (this.signal.aborted) throw new VerificationUnavailable("TIMEOUT");
      let info;
      try { info = await lstat(file); }
      catch { throw new VerificationUnavailable("UNREADABLE_SOURCE"); }
      // Never follow symlinks, including links inside allowed folders.
      if (info.isSymbolicLink()) throw new VerificationUnavailable("OUT_OF_SCOPE");
      if (info.isDirectory()) {
        const children = await readdir(file, { withFileTypes: true }).catch(() => {
          throw new VerificationUnavailable("UNREADABLE_SOURCE");
        });
        for (const child of children.sort((a, b) => a.name.localeCompare(b.name))) {
          if (protectedPath(child.name) || child.isSymbolicLink()) continue;
          await visit(resolve(file, child.name));
        }
        return;
      }
      if (!info.isFile()) return;
      if (++this.files > this.limits.maxFiles || info.size > this.limits.maxFileBytes ||
        (this.bytes += info.size) > this.limits.maxTotalBytes) {
        throw new VerificationUnavailable("SCAN_LIMIT");
      }
      let handle;
      try {
        handle = await open(file, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
        const actual = await handle.stat();
        if (!actual.isFile() || actual.size > this.limits.maxFileBytes) throw new VerificationUnavailable("SCAN_LIMIT");
        const data = await handle.readFile({ encoding: "utf8" });
        if (data.includes("\0")) return; // Skip binary files.
        entries.push({ path: relative(root, file).replaceAll(sep, "/"), content: data });
      } catch (error) {
        if (error instanceof VerificationUnavailable) throw error;
        throw new VerificationUnavailable("UNREADABLE_SOURCE");
      } finally { await handle?.close(); }
    };
    await visit(target);
    if (entries.length === 0) throw new VerificationUnavailable("INSUFFICIENT_EVIDENCE");
    return Object.freeze(entries);
  }

}
