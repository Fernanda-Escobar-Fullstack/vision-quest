/**
 * Tree-walking interpreter for Vision Quest programs.
 *
 * Validates a program with the semantic analyzer, then executes statements and
 * expressions against a runtime environment while enforcing step and iteration
 * limits. Security checks are delegated to an injected executor adapter.
 */

import type {
  BlockStatement, ConfigValue, Expression, Program, SecurityCheckExpression, Statement,
} from "../ast/index.ts";
import { expressionSourceSpan, leadingSteps, trailingSteps } from "../ast/index.ts";
import { parseSource } from "../parser/index.ts";
import { VqProjectResolver } from "../project/VqProjectResolver.ts";
import { SemanticAnalyzer } from "../semantic/index.ts";
import {
  RuntimeEnvironment, type ExecutionResult, type RuntimeLimits,
  type RuntimeValue, type SecurityCheckResult, type ConfigRuntimeValue,
} from "../runtime/RuntimeEnvironment.ts";
import type { SourceSpan } from "../lexer/tokens.ts";
import { SecurityEngineError } from "../runtime/SecurityCheckError.ts";
export type { ConfigRuntimeValue } from "../runtime/RuntimeEnvironment.ts";

/** A resolved security check prepared for execution by an adapter. */
export interface SecurityCheckRequest {
  readonly name: string;
  readonly verifierId: string;
  readonly source?: string;
  readonly target?: string;
  readonly options: Readonly<Record<string, ConfigRuntimeValue>>;
  readonly expectations: Readonly<Record<string, ConfigRuntimeValue>>;
}

/**
 * A real security adapter must be provided to run a check.
 */
export interface SecurityCheckExecutor {
  /**
   * Executes a prepared security check.
   * @param request The check name, verifier, inputs, and configuration.
   * @returns The security result, synchronously or as a promise.
   */
  execute(request: SecurityCheckRequest): SecurityCheckResult | Promise<SecurityCheckResult>;
}

/** Runtime configuration for the interpreter. */
export interface InterpreterOptions {
  /** Execution step and iteration limits. */
  readonly limits?: RuntimeLimits;
  /** Adapter that performs security checks. */
  readonly securityExecutor?: SecurityCheckExecutor;
}

/**
 * Execute the AST only after semantic validation passes.
 */
export class Interpreter {
  private readonly semanticAnalyzer: SemanticAnalyzer;
  private readonly options: InterpreterOptions;

  /**
   * Creates an interpreter using the given analyzer and options.
   * @param semanticAnalyzer Analyzer used to validate programs before execution.
   * @param options Optional runtime limits and security executor.
   */
  constructor(semanticAnalyzer: SemanticAnalyzer, options: InterpreterOptions = {}) {
    this.semanticAnalyzer = semanticAnalyzer;
    this.options = options;
  }

  /**
   * Resolves project imports and executes an entry file.
   * @param entryPath Path to the entry source file.
   * @param projectRoot Optional project root used to resolve imports.
   * @returns The execution result.
   */
  async runFile(entryPath: string, projectRoot?: string): Promise<ExecutionResult> {
    const project = await new VqProjectResolver().resolve(entryPath, projectRoot);
    return this.run(project, entryPath);
  }

  /**
   * Parses and executes source text.
   * @param source Program source text.
   * @param sourceName Name reported in diagnostics for this source.
   * @returns The execution result.
   */
  async runSource(source: string, sourceName = "<source>"): Promise<ExecutionResult> {
    return this.run(parseSource(source, sourceName), sourceName);
  }

  /**
   * Validates and executes a parsed program.
   * @param program Parsed program to run.
   * @param sourceName Name reported in diagnostics for this program.
   * @returns The execution result.
   * @throws {SemanticAnalysisError} When the program fails semantic validation.
   * @throws {RuntimeError} When execution encounters a runtime failure.
   */
  async run(program: Program, sourceName = "<source>"): Promise<ExecutionResult> {
    this.semanticAnalyzer.assertValid(program, sourceName);
    const env = new RuntimeEnvironment(sourceName, this.options.limits);

    for (const statement of program.body) await this.executeStatement(statement, env);
    return env.finish();
  }

  private async executeBlock(block: BlockStatement, env: RuntimeEnvironment): Promise<void> {
    env.enterScope();
    try {
      for (const statement of block.body) await this.executeStatement(statement, env);
    } finally {
      env.exitScope();
    }
  }

  private async executeStatement(statement: Statement, env: RuntimeEnvironment): Promise<void> {
    env.step(statement.span);
    switch (statement.kind) {
      case "ImportStatement":
        return env.fail("UNSUPPORTED_OPERATION", "Unresolved project import", statement.span);
      case "VariableDeclaration": {
        const value = await this.evaluate(statement.initializer, env);
        env.declare(statement.identifier.name, value, statement.identifier.span);
        return;
      }
      case "AssignmentExpression": {
        const value = await this.evaluate(statement.value, env);
        env.assign(statement.target.name, value, statement.target.span);
        return;
      }
      case "IfStatement": {
        // Run only the block whose condition is true.
        const condition = this.asBool(await this.evaluate(statement.test, env), statement.test.span, env);
        env.record("condition", `if = ${condition}`, expressionSourceSpan(statement.test));
        if (condition) await this.executeBlock(statement.consequent, env);
        else if (statement.alternate !== null) await this.executeBlock(statement.alternate, env);
        return;
      }
      case "WhileStatement": {
        // Recheck the condition and limit every loop iteration.
        while (true) {
          const condition = this.asBool(await this.evaluate(statement.test, env), statement.test.span, env);
          env.record("condition", `while = ${condition}`, expressionSourceSpan(statement.test));
          if (!condition) break;
          env.iteration(statement.span);
          await this.executeBlock(statement.body, env);
        }
        return;
      }
      case "PrintStatement":
        env.print(await this.evaluate(statement.argument, env), statement.span);
        return;
      case "AssertStatement": {
        const passed = this.asBool(await this.evaluate(statement.argument, env), statement.argument.span, env);
        env.record("assert", passed ? "passed" : "failed", statement.span);
        if (!passed) env.fail("ASSERTION_FAILED", "Assertion failed", statement.span);
        return;
      }
      default:
        return env.fail("UNSUPPORTED_OPERATION", "Unsupported statement", (statement as Statement).span);
    }
  }

  private async evaluate(expression: Expression, env: RuntimeEnvironment): Promise<RuntimeValue> {
    if (expression.evaluation === undefined) {
      env.step(expression.span);
      return this.evaluateValue(expression, env);
    }
    // Apply the original step budget before returning an optimized value.
    for (const span of leadingSteps(expression)) env.step(span);
    const value = await this.evaluateValue(expression, env);
    for (const group of trailingSteps(expression)) {
      if (group.when === undefined || group.when === value) {
        for (const span of group.spans) env.step(span);
      }
    }
    return value;
  }

  private async evaluateValue(expression: Expression, env: RuntimeEnvironment): Promise<RuntimeValue> {
    switch (expression.kind) {
      case "IntegerLiteral": return BigInt(expression.value);
      case "BooleanLiteral": return expression.value;
      case "StringLiteral": return expression.value;
      case "Identifier": return env.read(expression.name, expression.span);
      case "GroupingExpression": return this.evaluate(expression.expression, env);
      case "UnaryExpression": {
        const value = await this.evaluate(expression.argument, env);
        if (expression.operator === "!") return !this.asBool(value, expression.span, env);
        if (expression.operator === "-") return -this.asInt(value, expression.span, env);
        return env.fail("UNSUPPORTED_OPERATION", `Unsupported unary operator`, expression.span);
      }
      case "LogicalExpression": {
        // Skip the right side when the left side decides the result.
        const left = this.asBool(await this.evaluate(expression.left, env), expression.left.span, env);
        if (expression.operator === "&&") {
          return left && this.asBool(await this.evaluate(expression.right, env), expression.right.span, env);
        }
        if (expression.operator === "||") {
          return left || this.asBool(await this.evaluate(expression.right, env), expression.right.span, env);
        }
        return env.fail("UNSUPPORTED_OPERATION", "Unsupported logical operator", expression.span);
      }
      case "BinaryExpression": {
        const left = await this.evaluate(expression.left, env);
        const right = await this.evaluate(expression.right, env);
        if (expression.operator === "==") return left === right;
        if (expression.operator === "!=") return left !== right;

        const a = this.asInt(left, expression.left.span, env);
        const b = this.asInt(right, expression.right.span, env);
        switch (expression.operator) {
          case "+": return a + b;
          case "-": return a - b;
          case "*": return a * b;
          case "/":
            if (b === 0n) env.fail("DIVISION_BY_ZERO", "Division by zero", expression.span);
            return a / b; // BigInt division rounds toward zero.
          case ">": return a > b;
          case "<": return a < b;
          case ">=": return a >= b;
          case "<=": return a <= b;
          default: return env.fail("UNSUPPORTED_OPERATION", "Unsupported binary operator", expression.span);
        }
      }
      case "ResultPropertyAccess": {
        const value = env.read(expression.object.name, expression.object.span);
        if (!this.isSecurityResult(value)) {
          return env.fail("TYPE_ERROR", "A security result is required", expression.span);
        }
        // Preserve the verification origin without claiming an Analysis ID for live checks.
        if (expression.property === "origin") return value.origin ?? "LIVE";
        if (expression.property === "analysis_id") return value.analysisId ?? null;
        if (expression.property === "evidence_refs") return value.evidenceRefs ?? Object.freeze([]);
        if (expression.property === "finding_refs") return value.findings?.map((finding) => finding.id) ?? Object.freeze([]);
        if (expression.property === "execution_status") return value.executionStatus ??
          (value.status === "NOT_VERIFIED" ? "INCOMPLETE" : value.status === "NOT_APPLICABLE" ? "SKIPPED" : "COMPLETED");
        if (expression.property === "reason") return value.reason ?? null;
        if (!(expression.property in value)) {
          return env.fail("UNSUPPORTED_OPERATION", "Unsupported result property", expression.span);
        }
        return value[expression.property];
      }
      case "SecurityCheckExpression": return this.executeCheck(expression, env);
      default: return env.fail("UNSUPPORTED_OPERATION", "Unsupported expression", (expression as Expression).span);
    }
  }

  private asInt(value: RuntimeValue, span: SourceSpan, env: RuntimeEnvironment): bigint {
    if (typeof value !== "bigint") env.fail("TYPE_ERROR", "Expected int", span);
    return value;
  }

  private asBool(value: RuntimeValue, span: SourceSpan, env: RuntimeEnvironment): boolean {
    if (typeof value !== "boolean") env.fail("TYPE_ERROR", "Expected bool", span);
    return value;
  }

  private isSecurityResult(value: RuntimeValue): value is SecurityCheckResult {
    return value !== null && typeof value === "object" && !Array.isArray(value);
  }

  private async configValue(value: ConfigValue, env: RuntimeEnvironment): Promise<ConfigRuntimeValue> {
    if (value.kind === "ConfigList") {
      const items: (bigint | boolean | string)[] = [];
      for (const element of value.elements) {
        const item = await this.evaluate(element, env);
        if (typeof item !== "bigint" && typeof item !== "boolean" && typeof item !== "string") {
          env.fail("TYPE_ERROR", "Invalid configuration value", element.span);
        }
        items.push(item);
      }
      return Object.freeze(items);
    }
    const item = await this.evaluate(value, env);
    if (typeof item !== "bigint" && typeof item !== "boolean" && typeof item !== "string") {
      return env.fail("TYPE_ERROR", "Invalid configuration value", value.span);
    }
    return item;
  }

  private async executeCheck(expression: SecurityCheckExpression, env: RuntimeEnvironment): Promise<SecurityCheckResult> {
    const executor = this.options.securityExecutor;
    if (executor === undefined) {
      env.record("check-error", "No security executor", expression.span);
      return env.fail("UNSUPPORTED_OPERATION", "Security checks need a real Security Engine adapter", expression.span);
    }

    const use = expression.items.find((item) => item.kind === "UseClause");
    if (use === undefined) env.fail("UNSUPPORTED_OPERATION", "Missing verifier", expression.span);
    const source = expression.items.find((item) => item.kind === "SourceClause");
    const target = expression.items.find((item) => item.kind === "TargetClause");
    const options: Record<string, ConfigRuntimeValue> = Object.create(null);
    const expectations: Record<string, ConfigRuntimeValue> = Object.create(null);
    for (const item of expression.items) {
      if (item.kind === "OptionsBlock" || item.kind === "ExpectBlock") {
        const fields = item.kind === "OptionsBlock" ? options : expectations;
        for (const entry of item.entries) fields[entry.key.name] = await this.configValue(entry.value, env);
      }
    }
    const request: SecurityCheckRequest = Object.freeze({
      name: expression.name.value,
      verifierId: `${use.reference.module.name}.${use.reference.verifier.name}`,
      ...(source === undefined ? {} : { source: source.path.value }),
      ...(target === undefined ? {} : { target: target.url.value }),
      options: Object.freeze(options),
      expectations: Object.freeze(expectations),
    });

    // Record the check before calling the real security adapter.
    env.record("check-start", request.verifierId, expression.span);
    let result: SecurityCheckResult;
    try {
      result = await executor.execute(request);
    } catch (error) {
      // Never include adapter errors or secret configuration in the trace.
      if (error instanceof SecurityEngineError) {
        env.record("check-error", error.code, expression.span);
        return env.fail(error.code, error.message, expression.span);
      }
      env.record("check-error", "SECURITY_EXECUTION_FAILED", expression.span);
      return env.fail("SECURITY_EXECUTION_FAILED", "Security check execution failed", expression.span);
    }

    // Never accept a fake success or an invalid result.
    if (!this.validResult(result)) {
      env.record("check-error", "INVALID_SECURITY_RESULT", expression.span);
      return env.fail("INVALID_SECURITY_RESULT", "Security adapter returned an invalid result", expression.span);
    }
    const saved = Object.freeze({ ...result, evidence: Object.freeze([...result.evidence]) });
    env.record("check", `${request.verifierId}: ${saved.status}`, expression.span);
    return saved;
  }

  private validResult(value: unknown): value is SecurityCheckResult {
    if (value === null || typeof value !== "object" || Array.isArray(value)) return false;
    const item = value as Record<string, unknown>;
    const validStatuses = ["PASS", "FAIL", "WARNING", "NOT_VERIFIED", "NOT_APPLICABLE"];
    return typeof item.id === "string" && item.id.trim().length > 0 &&
      typeof item.status === "string" && validStatuses.includes(item.status) &&
      typeof item.findings_count === "bigint" && item.findings_count >= 0n &&
      (item.severity === null || typeof item.severity === "string") &&
      Array.isArray(item.evidence) && item.evidence.every((entry: unknown) => typeof entry === "string") &&
      (item.status !== "PASS" || item.evidence.length > 0);
  }
}
