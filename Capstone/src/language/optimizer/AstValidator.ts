/**
 * Structural validator for the execution AST.
 *
 * Enforces the exact shape, literals, operators, source-span provenance, and
 * expression-evaluation metadata of every node, including security-check
 * configuration, so optimization passes cannot smuggle in invalid nodes.
 */
import { RESULT_PROPERTIES } from "../ast/index.ts";
import { AstValidationError } from "./AstValidationError.ts";

type Rule = string | readonly string[];
const expression = ["IntegerLiteral", "BooleanLiteral", "StringLiteral", "Identifier", "UnaryExpression", "BinaryExpression", "LogicalExpression", "GroupingExpression", "ResultPropertyAccess", "SecurityCheckExpression"];
const statement = ["ImportStatement", "VariableDeclaration", "AssignmentExpression", "IfStatement", "WhileStatement", "PrintStatement", "AssertStatement"];
const scalar = ["IntegerLiteral", "BooleanLiteral", "StringLiteral", "Identifier", "UnaryExpression"];
const rules: Readonly<Record<string, Readonly<Record<string, Rule>>>> = {
  Program: { body: ["array", ...statement] },
  BlockStatement: { body: ["array", ...statement] },
  ImportStatement: { path: ["StringLiteral"] },
  VariableDeclaration: { identifier: ["Identifier"], initializer: expression },
  AssignmentExpression: { target: ["Identifier"], value: expression },
  IfStatement: { test: expression, consequent: ["BlockStatement"], alternate: ["nullable", "BlockStatement"] },
  WhileStatement: { test: expression, body: ["BlockStatement"] },
  PrintStatement: { argument: expression }, AssertStatement: { argument: expression },
  IntegerLiteral: { value: "digits" }, BooleanLiteral: { value: "boolean" }, StringLiteral: { value: "string" },
  Identifier: { name: "identifier" },
  UnaryExpression: { operator: "unary", argument: expression },
  BinaryExpression: { operator: "binary", left: expression, right: expression },
  LogicalExpression: { operator: "logical", left: expression, right: expression },
  GroupingExpression: { expression }, ResultPropertyAccess: { object: ["Identifier"], property: "property" },
  SecurityCheckExpression: { name: ["StringLiteral"], items: ["array", "UseClause", "SourceClause", "TargetClause", "OptionsBlock", "ExpectBlock"] },
  UseClause: { reference: ["VerifierReference"] }, VerifierReference: { module: ["Identifier"], verifier: ["Identifier"] },
  SourceClause: { path: ["StringLiteral"] }, TargetClause: { url: ["StringLiteral"] },
  OptionsBlock: { entries: ["array", "ConfigEntry"] }, ExpectBlock: { entries: ["array", "ConfigEntry"] },
  ConfigEntry: { key: ["Identifier"], value: [...scalar, "ConfigList"] }, ConfigList: { elements: ["array", ...scalar] },
};
const operators: Readonly<Record<string, readonly string[]>> = {
  unary: ["!", "-"], binary: ["+", "-", "*", "/", "==", "!=", ">", "<", ">=", "<="], logical: ["&&", "||"], property: RESULT_PROPERTIES,
};

function record(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value) && Object.getPrototypeOf(value) === Object.prototype;
}

function position(value: unknown): value is { offset: number; line: number; column: number } {
  return record(value) && ["offset", "line", "column"].every((key) => Number.isSafeInteger(value[key])) &&
    Number(value.offset) >= 0 && Number(value.line) >= 1 && Number(value.column) >= 1;
}

function spanKey(value: unknown, crossFileRoot: boolean): string | null {
  if (!record(value) || !position(value.start) || !position(value.end) ||
      (value.sourceName !== undefined && typeof value.sourceName !== "string") ||
      (!crossFileRoot && (value.end.offset < value.start.offset || value.end.line < value.start.line ||
      (value.end.line === value.start.line && value.end.column < value.start.column)))) return null;
  return JSON.stringify([value.sourceName, value.start.offset, value.start.line, value.start.column, value.end.offset, value.end.line, value.end.column]);
}

// Validates every AST slot, including security configuration and source provenance.
/** Validates program AST shape, literals, operators, spans, and evaluation metadata. */
export class AstValidator {
  /**
   * Validates a program and collects its source-span keys.
   *
   * @param program The value expected to be a `Program`.
   * @param stage Stage name included in any validation error.
   * @param originalSpans When provided, every span in the program must be one of
   *   these previously recorded keys.
   * @returns The set of source-span keys found in the program.
   * @throws {AstValidationError} When any node, field, span, or evaluation
   *   metadata is invalid or unexpected.
   */
  validate(program: unknown, stage: string, originalSpans?: ReadonlySet<string>): ReadonlySet<string> {
    const spans = new Set<string>();
    const visited = new Set<object>();
    const fail = (path: string, message: string): never => { throw new AstValidationError(stage, `${path}: ${message}`); };
    const validateSpan = (value: unknown, path: string): void => {
      const key = spanKey(value, false);
      if (key === null || (originalSpans && !originalSpans.has(key))) fail(path, "Invalid or unknown execution span");
      else spans.add(key);
    };
    const validateSteps = (value: unknown, path: string): void => {
      if (!Array.isArray(value)) return fail(path, "Expected execution spans");
      for (const item of value) validateSpan(item, path);
    };
    const validateEvaluation = (value: unknown, path: string): void => {
      if (!record(value) || Object.keys(value).some((key) => !["sourceSpan", "before", "after"].includes(key)) || !Array.isArray(value.after)) return fail(path, "Invalid expression evaluation");
      validateSpan(value.sourceSpan, path);
      validateSteps(value.before, path);
      for (const group of value.after) {
        if (!record(group) || Object.keys(group).some((key) => !["when", "spans"].includes(key)) || (group.when !== undefined && typeof group.when !== "boolean")) return fail(path, "Invalid trailing execution steps");
        validateSteps(group.spans, path);
      }
    };
    const visit = (value: unknown, allowed: readonly string[], path: string, executable = false): void => {
      if (!record(value) || typeof value.kind !== "string" || !allowed.includes(value.kind)) return fail(path, "Unexpected AST node");
      if (visited.has(value)) return fail(path, "Repeated or cyclic AST node");
      visited.add(value);
      // Resolved project roots may combine positions from different source files.
      const crossFileRoot = value.kind === "Program" && record(value.span) && Array.isArray(value.body) &&
        value.body.some((item: unknown) => record(item) && record(item.span) && item.span.sourceName !== (value.span as Record<string, unknown>).sourceName);
      const span = spanKey(value.span, crossFileRoot);
      if (span === null || (originalSpans && !originalSpans.has(span))) return fail(path, "Invalid or unknown source span");
      spans.add(span);
      const fields = rules[value.kind];
      for (const [key, rule] of Object.entries(fields)) {
        const child = value[key];
        const location = `${path}.${key}`;
        if (typeof rule === "string") {
          const valid = rule === "digits" ? typeof child === "string" && /^[0-9]+$/.test(child) :
            rule === "identifier" ? typeof child === "string" && /^[A-Za-z_][A-Za-z0-9_]*$/.test(child) :
            operators[rule] ? typeof child === "string" && operators[rule].includes(child) : typeof child === rule;
          if (!valid) fail(location, "Invalid field value");
        } else if (rule[0] === "array") {
          if (!Array.isArray(child)) return fail(location, "Expected an array");
          for (let index = 0; index < child.length; index += 1) visit(child[index], rule.slice(1), `${location}[${index}]`);
        } else if (rule[0] === "nullable") {
          if (child !== null) visit(child, rule.slice(1), location);
        } else visit(child, rule, location, rule === expression && (executable || statement.includes(value.kind)));
      }
      const allowsEvaluation = executable && value.kind !== "SecurityCheckExpression";
      if (allowsEvaluation && Object.hasOwn(value, "evaluation")) validateEvaluation(value.evaluation, `${path}.evaluation`);
      if (Object.keys(value).some((key) => key !== "kind" && key !== "span" && !(key === "evaluation" && allowsEvaluation) && !Object.hasOwn(fields, key))) fail(path, "Unexpected AST field");
      if ((value.kind === "ConfigEntry" || value.kind === "ConfigList")) {
        const values = value.kind === "ConfigEntry" ? [value.value] : value.elements as unknown[];
        for (const item of values) {
          if (record(item) && item.kind === "UnaryExpression" && (item.operator !== "-" || !record(item.argument) || item.argument.kind !== "IntegerLiteral")) fail(path, "Invalid configuration integer");
        }
      }
    };
    visit(program, ["Program"], "program");
    return spans;
  }
}
