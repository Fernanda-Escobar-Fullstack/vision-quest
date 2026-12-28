// Shared native test-record parser; security bridges and standalone runners use the same format.
export type CFinalValue = Readonly<{ type: "int" | "bool" | "string"; value: string }>;

// Removes test metadata from stderr without hiding real native runtime errors.
export function extractFinalVariables(stderr: string): {
  readonly stderr: string;
  readonly variables: Readonly<Record<string, CFinalValue>>;
} {
  const variables: Record<string, CFinalValue> = {};
  const remaining: string[] = [];
  for (const line of stderr.split("\n")) {
    if (!line.startsWith("\u001eVQ_VAR|")) {
      remaining.push(line);
      continue;
    }
    const match = /^\u001eVQ_VAR\|([A-Za-z_][A-Za-z_0-9]*)\|(int|bool|string)\|([^\r]*)$/.exec(line);
    if (!match) {
      remaining.push(line);
      continue;
    }
    const name = match[1]!;
    const type = match[2]! as CFinalValue["type"];
    const raw = match[3]!;
    if (type === "int" && !/^-?[0-9]+$/.test(raw)) { remaining.push(line); continue; }
    if (type === "bool" && raw !== "true" && raw !== "false") { remaining.push(line); continue; }
    if (type === "string" && (!/^(?:[0-9a-f]{2})*$/.test(raw))) { remaining.push(line); continue; }
    variables[name] = { type, value: type === "string" ? Buffer.from(raw, "hex").toString("utf8") : raw };
  }
  return { stderr: remaining.join("\n"), variables };
}
