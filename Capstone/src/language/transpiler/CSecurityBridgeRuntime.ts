/**
 * Generates the C side of the security bridge line protocol.
 *
 * The generated code only encodes requests and decodes responses over stdio;
 * verification itself runs in a separately configured trusted host.
 */
import type { CTypeMapper } from "./CTypeMapper.ts";

/**
 * Generates a bounded line protocol; no shell, network or verifier logic runs in C.
 *
 * @param types Type mapper used for integer width and result fields.
 * @returns C11 source implementing bridge encoding and response decoding.
 */
export function cSecurityBridgeRuntime(types: CTypeMapper): string {
  return `// Every bridge request must be handled by a separately configured trusted host.
static inline void vq_bridge_error(const char *code) {
  fprintf(stderr, "SECURITY_BRIDGE_ERROR: %s\\n", code);
  exit(2);
}

// Encodes untrusted text as hexadecimal bytes before writing a request field.
static inline void vq_bridge_hex(const char *value) {
  const unsigned char *cursor = (const unsigned char *)value;
  size_t count = 0;
  while (*cursor) {
    if (++count > 8192) vq_bridge_error("FIELD_LIMIT");
    printf("%02x", (unsigned int)*cursor++);
  }
}

static inline void vq_bridge_begin(const char *name, const char *verifier, const char *source, const char *target) {
  const char *enabled = getenv("VQ_SECURITY_BRIDGE");
  if (!enabled || strcmp(enabled, "stdio") != 0) vq_bridge_error("NOT_CONFIGURED");
  printf("\\036VQ2|BEGIN|%s|%s|%s|%s\\n", name, verifier, source ? source : "~", target ? target : "~");
}

static inline void vq_bridge_int(const char *section, const char *key, ${types.cType("int")} value) {
  printf("\\036VQ2|FIELD|%s|%s|I|%" PRId${types.integerWidth} "\\n", section, key, value);
}

static inline void vq_bridge_bool(const char *section, const char *key, bool value) {
  printf("\\036VQ2|FIELD|%s|%s|B|%d\\n", section, key, value ? 1 : 0);
}

static inline void vq_bridge_string(const char *section, const char *key, const char *value) {
  printf("\\036VQ2|FIELD|%s|%s|S|", section, key);
  vq_bridge_hex(value);
  putchar('\\n');
}

static inline void vq_bridge_list_begin(const char *section, const char *key) {
  printf("\\036VQ2|LIST|%s|%s\\n", section, key);
}
static inline void vq_bridge_list_end(void) { puts("\\036VQ2|ENDLIST"); }
static inline void vq_bridge_run(void) { puts("\\036VQ2|RUN"); fflush(stdout); }

// Reads one complete response line, rejecting truncation and protocol confusion.
static inline char *vq_bridge_line(void) {
  static char line[65536];
  if (!fgets(line, sizeof(line), stdin)) vq_bridge_error("HOST_UNAVAILABLE");
  size_t length = strlen(line);
  if (!length || line[length - 1] != '\\n') vq_bridge_error("RESPONSE_LIMIT");
  line[length - 1] = '\\0';
  return line;
}

static inline int vq_bridge_nibble(char value) {
  if (value >= '0' && value <= '9') return value - '0';
  if (value >= 'a' && value <= 'f') return value - 'a' + 10;
  return -1;
}

// Returned strings remain owned by the process until termination.
static inline char *vq_bridge_decode(const char *encoded) {
  size_t length = strlen(encoded);
  if (length > 16384 || length % 2) vq_bridge_error("INVALID_HEX");
  char *text = calloc(length / 2 + 1, 1);
  if (!text) vq_bridge_error("OUT_OF_MEMORY");
  for (size_t index = 0; index < length; index += 2) {
    int left = vq_bridge_nibble(encoded[index]);
    int right = vq_bridge_nibble(encoded[index + 1]);
    if (left < 0 || right < 0 || (!left && !right)) vq_bridge_error("INVALID_HEX");
    text[index / 2] = (char)((left << 4) | right);
  }
  return text;
}

static inline vq_security_status vq_bridge_status(const char *text) {
  if (strcmp(text, "PASS") == 0) return VQ_SECURITY_PASS;
  if (strcmp(text, "FAIL") == 0) return VQ_SECURITY_FAIL;
  if (strcmp(text, "WARNING") == 0) return VQ_SECURITY_WARNING;
  if (strcmp(text, "NOT_VERIFIED") == 0) return VQ_SECURITY_NOT_VERIFIED;
  if (strcmp(text, "NOT_APPLICABLE") == 0) return VQ_SECURITY_NOT_APPLICABLE;
  vq_bridge_error("INVALID_STATUS");
  return VQ_SECURITY_NOT_VERIFIED;
}

// Fails closed when the host returns incomplete or malformed verification data.
static inline vq_security_check_result vq_bridge_receive(void) {
  char *line = vq_bridge_line();
  char *part = strtok(line, "|"), *kind = strtok(NULL, "|");
  if (!part || strcmp(part, "VQ2") || !kind) vq_bridge_error("INVALID_RESPONSE");
  if (strcmp(kind, "ERROR") == 0) vq_bridge_error("VERIFIER_ERROR");
  if (strcmp(kind, "RESULT") != 0) vq_bridge_error("INVALID_RESPONSE");
  char *id = strtok(NULL, "|"), *status = strtok(NULL, "|");
  char *count = strtok(NULL, "|"), *severity = strtok(NULL, "|");
  char *reason = strtok(NULL, "|"), *evidenceCount = strtok(NULL, "|");
  char *origin = strtok(NULL, "|"), *analysisId = strtok(NULL, "|");
  char *referenceCount = strtok(NULL, "|");
  char *findingCount = strtok(NULL, "|"), *executionStatus = strtok(NULL, "|");
  if (!id || !status || !count || !severity || !reason || !evidenceCount ||
    !origin || !analysisId || !referenceCount || !findingCount || !executionStatus || strtok(NULL, "|"))
    vq_bridge_error("INVALID_RESPONSE");
  vq_security_check_result result;
  result.id = vq_bridge_decode(id);
  result.status = vq_bridge_status(status);
  if (strcmp(origin, "LIVE") == 0) result.origin = VQ_ORIGIN_LIVE;
  else if (strcmp(origin, "SNAPSHOT") == 0) result.origin = VQ_ORIGIN_SNAPSHOT;
  else vq_bridge_error("INVALID_PROVENANCE");
  if (strcmp(executionStatus, "COMPLETED") && strcmp(executionStatus, "INCOMPLETE") &&
    strcmp(executionStatus, "SKIPPED")) vq_bridge_error("INVALID_EXECUTION_STATUS");
  // Use immutable C strings because the response buffer is reused for evidence lines.
  result.execution_status = strcmp(executionStatus, "COMPLETED") == 0 ? "COMPLETED" :
    strcmp(executionStatus, "INCOMPLETE") == 0 ? "INCOMPLETE" : "SKIPPED";
  result.analysis_id = strcmp(analysisId, "~") == 0 ? NULL :
    (analysisId[0] == 'h' ? vq_bridge_decode(analysisId + 1) :
      (vq_bridge_error("INVALID_ANALYSIS_ID"), (char *)NULL));
  if ((result.origin == VQ_ORIGIN_LIVE && result.analysis_id != NULL) ||
    (result.origin == VQ_ORIGIN_SNAPSHOT && result.analysis_id == NULL))
    vq_bridge_error("INVALID_PROVENANCE");
  char *after = NULL;
  errno = 0;
  intmax_t findings = strtoimax(count, &after, 10);
  if (errno || !after || *after || findings < 0 || findings > INT${types.integerWidth}_MAX)
    vq_bridge_error("INVALID_FINDINGS");
  result.findings_count = (${types.cType("int")})findings;
  result.severity = strcmp(severity, "~") == 0 ? NULL : (severity[0] == 'h' ? vq_bridge_decode(severity + 1) : (vq_bridge_error("INVALID_SEVERITY"), (char *)NULL));
  result.reason = strcmp(reason, "~") == 0 ? NULL : (reason[0] == 'h' ? vq_bridge_decode(reason + 1) : (vq_bridge_error("INVALID_REASON"), (char *)NULL));
  after = NULL;
  errno = 0;
  unsigned long total = strtoul(evidenceCount, &after, 10);
  if (errno || !after || *after || total > 64) vq_bridge_error("INVALID_EVIDENCE_COUNT");
  char *refAfter = NULL;
  errno = 0;
  unsigned long refTotal = strtoul(referenceCount, &refAfter, 10);
  if (errno || !refAfter || *refAfter || refTotal > 128)
    vq_bridge_error("INVALID_EVIDENCE_REFS");
  char *findingAfter = NULL;
  errno = 0;
  unsigned long findingTotal = strtoul(findingCount, &findingAfter, 10);
  if (errno || !findingAfter || *findingAfter || findingTotal > 128)
    vq_bridge_error("INVALID_FINDING_REFS");
  result.finding_refs.count = (size_t)findingTotal;
  result.finding_refs.items = calloc((size_t)findingTotal + 1, sizeof(char *));
  if (!result.finding_refs.items) vq_bridge_error("OUT_OF_MEMORY");
  result.evidence_refs.count = (size_t)refTotal;
  result.evidence_refs.items = calloc((size_t)refTotal + 1, sizeof(char *));
  if (!result.evidence_refs.items) vq_bridge_error("OUT_OF_MEMORY");
  result.evidence.count = (size_t)total;
  result.evidence.items = calloc((size_t)total + 1, sizeof(char *));
  if (!result.evidence.items) vq_bridge_error("OUT_OF_MEMORY");
  for (size_t index = 0; index < (size_t)total; index++) {
    char *entry = vq_bridge_line();
    if (strncmp(entry, "VQ2|EVIDENCE|", 13)) vq_bridge_error("INVALID_EVIDENCE");
    result.evidence.items[index] = vq_bridge_decode(entry + 13);
  }
  for (size_t index = 0; index < (size_t)refTotal; index++) {
    char *entry = vq_bridge_line();
    if (strncmp(entry, "VQ2|REFERENCE|", 14)) vq_bridge_error("INVALID_EVIDENCE_REFS");
    result.evidence_refs.items[index] = vq_bridge_decode(entry + 14);
  }
  for (size_t index = 0; index < (size_t)findingTotal; index++) {
    char *entry = vq_bridge_line();
    if (strncmp(entry, "VQ2|FINDING|", 12)) vq_bridge_error("INVALID_FINDING_REFS");
    result.finding_refs.items[index] = vq_bridge_decode(entry + 12);
  }
  if (strcmp(vq_bridge_line(), "VQ2|DONE") != 0) vq_bridge_error("INVALID_RESPONSE");
  if (result.status == VQ_SECURITY_PASS && total == 0) vq_bridge_error("INVALID_PASS");
  return result;
}
`;
}
