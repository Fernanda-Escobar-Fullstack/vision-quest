/**
 * Parses the restricted folded WebAssembly text dialect emitted by the Vision
 * Quest WASM generator.
 *
 * This is a small structural reader, not a general-purpose WAT parser.
 */

/**
 * A parsed WAT node: either an atom (string) or a nested form.
 */
export type WatNode = string | WatNode[];
/**
 * A parenthesized WAT form.
 */
export type WatForm = WatNode[];

/**
 * @param node Node expected to be a form.
 * @returns The node as a WAT form.
 * @throws {Error} When the node is not an array.
 */
export function form(node: WatNode | undefined): WatForm {
  if (!Array.isArray(node)) throw new Error("INVALID_GENERATED_WAT: Expected form");
  return node;
}
/**
 * @param node Node expected to be an atom.
 * @returns The node as a string.
 * @throws {Error} When the node is not a string.
 */
export function atom(node: WatNode | undefined): string {
  if (typeof node !== "string") throw new Error("INVALID_GENERATED_WAT: Expected atom");
  return node;
}
/**
 * @param node Node to inspect.
 * @returns The leading atom of a form, or `undefined` when there is none.
 */
export function tag(node: WatNode | undefined): string | undefined {
  return Array.isArray(node) && typeof node[0] === "string" ? node[0] : undefined;
}

/**
 * Reads the restricted folded WAT dialect emitted by Vision Quest, not arbitrary WAT.
 *
 * @param source Generated WAT text.
 * @returns The single parsed module form.
 * @throws {Error} When the text is malformed or does not contain exactly one module.
 */
export function readGeneratedWat(source: string): WatForm {
  const tokens = source.match(/"(?:[^"\\]|\\.)*"|[^\s()"]+|[()]/g) ?? [];
  let position = 0;
  function read(): WatNode {
    const token = tokens[position++];
    if (!token || token === ")") throw new Error("INVALID_GENERATED_WAT");
    if (token !== "(") return token;
    const children: WatNode[] = [];
    while (tokens[position] !== ")") {
      if (position >= tokens.length) throw new Error("INVALID_GENERATED_WAT: Unclosed form");
      children.push(read());
    }
    position++;
    return children;
  }
  const root = form(read());
  if (position !== tokens.length || root[0] !== "module") throw new Error("INVALID_GENERATED_WAT: Expected one module");
  return root;
}
