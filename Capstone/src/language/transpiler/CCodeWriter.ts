/**
 * Module providing a small indentation-aware writer for generated C11 source.
 *
 * It tracks block depth and emits lines deterministically so generated code is
 * stable across runs.
 */

/**
 * Formats generated C11 statements and braces with consistent two-space
 * indentation.
 */
export class CCodeWriter {
  private readonly lines: string[] = [];
  private indentLevel = 0;

  /**
   * Writes a line at the current block depth.
   *
   * @param line Text to append; an empty string produces a blank line.
   */
  write(line = ""): void {
    this.lines.push(`${"  ".repeat(this.indentLevel)}${line}`);
  }

  /**
   * Starts a control-flow block or a standalone nested scope.
   *
   * @param header Optional statement placed before the opening brace.
   */
  open(header = ""): void {
    this.write(header ? `${header} {` : "{");
    this.indentLevel += 1;
  }

  /**
   * Closes the most recent C block.
   *
   * @throws {Error} When no block is currently open.
   */
  close(): void {
    if (this.indentLevel === 0) throw new Error("Cannot close a C block that was not opened");
    this.indentLevel -= 1;
    this.write("}");
  }

  /**
   * Produces deterministic source text without trailing whitespace.
   *
   * @returns All written lines joined with newline characters.
   */
  text(): string {
    return this.lines.join("\n");
  }
}
