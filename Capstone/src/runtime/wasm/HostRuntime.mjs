const properties = ["id", "status", "findings_count", "severity", "evidence", "evidence_refs", "finding_refs", "origin", "analysis_id", "reason", "execution_status"];
const errors = ["UNKNOWN_ERROR", "ASSERTION_FAILED", "INTEGER_OVERFLOW", "STEP_LIMIT", "ITERATION_LIMIT", "DIVISION_BY_ZERO"];

// Only the trusted host performs verification; the module receives opaque handles.
export function createHost(manifest, execute, print) {
  if (manifest.version !== 1) throw new Error("INVALID_WASM_MANIFEST");
  const handles = [null];
  let pending = null;
  const store = value => {
    if (handles.length >= 1000000) throw new Error("WASM_HANDLE_LIMIT");
    return handles.push(value) - 1;
  };
  const get = handle => {
    if (!Number.isInteger(handle) || handle < 0 || handle >= handles.length) throw new Error("INVALID_WASM_HANDLE");
    return handles[handle];
  };
  const checked = value => {
    const n = BigInt(value);
    if (n < -2147483648n || n > 2147483647n) throw new Error("INTEGER_OVERFLOW");
    return Number(n);
  };
  return { vq: {
    string(index) {
      const value = manifest.strings[index];
      if (typeof value !== "string") throw new Error("INVALID_WASM_STRING");
      return store(value);
    },
    equal(a, b) { return Number(get(a) === get(b)); },
    print(type, value) {
      const data = type === 0 ? value : type === 1 ? Boolean(value) : get(value);
      print(typeof data === "object" && data !== null ? JSON.stringify(data) : String(data));
    },
    begin(id) {
      if (pending || !manifest.checks[id]) throw new Error("INVALID_WASM_CHECK");
      pending = { id, values: [], types: manifest.checks[id].fields.flatMap(field => field.types) };
    },
    field(value) {
      if (!pending || pending.values.length >= pending.types.length) throw new Error("INVALID_WASM_FIELD");
      const type = pending.types[pending.values.length];
      pending.values.push(type === "int" ? String(value) : type === "bool" ? Boolean(value) : get(value));
    },
    check() {
      if (!pending || pending.values.length !== pending.types.length) throw new Error("INVALID_WASM_CHECK");
      const { id, values } = pending;
      pending = null;
      const result = execute(id, values);
      if (!result || !["PASS", "FAIL", "WARNING", "NOT_VERIFIED", "NOT_APPLICABLE"].includes(result.status) ||
          typeof result.id !== "string" || !Array.isArray(result.evidence) || (result.status === "PASS" && !result.evidence.length)) throw new Error("INVALID_SECURITY_RESULT");
      return store(result);
    },
    property(handle, index) {
      const result = get(handle);
      const key = properties[index];
      if (!result || typeof result !== "object" || !key) throw new Error("INVALID_WASM_PROPERTY");
      if (key === "findings_count") return checked(result.findings_count);
      const value = key === "origin" ? result.origin ?? "LIVE" : key === "analysis_id" ? result.analysisId ?? null :
        key === "evidence_refs" ? result.evidenceRefs ?? [] : key === "finding_refs" ? result.findings?.map(item => item.id) ?? [] :
        key === "execution_status" ? result.executionStatus ?? (result.status === "NOT_VERIFIED" ? "INCOMPLETE" : result.status === "NOT_APPLICABLE" ? "SKIPPED" : "COMPLETED") :
        result[key] ?? null;
      return store(value);
    },
    error(code) { throw new Error(errors[code] ?? "WASM_RUNTIME_ERROR"); },
  } };
}
