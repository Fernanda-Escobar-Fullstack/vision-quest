/** Developer-facing explanations complement, but never change, the executable contracts. */
export interface Localized { readonly en: string; readonly es: string }
export interface Field { readonly type: string; readonly description: string; readonly comparison?: string; readonly required: boolean; readonly min?: number; readonly max?: number; readonly minItems?: number; readonly maxItems?: number; readonly allowedValues?: readonly unknown[] }
export interface Contract { readonly id: string; readonly module: string; readonly name: string; readonly description: string; readonly source: string; readonly target: string; readonly requireAnyInput: boolean; readonly authorizationRequired: boolean; readonly options: Readonly<Record<string, Field>>; readonly expectations: Readonly<Record<string, Field>>; readonly implementationStatus: string }
const pair = (en: string, es: string): Localized => ({ en, es });
export const MODULE_LIMITS: Readonly<Record<string, Localized>> = {
  secrets: pair("Local pattern/ignore-rule review, not Git-history scanning, credential validation, or proof of complete secret coverage. Matches are redacted.", "Revisión local de patrones y exclusiones; no analiza el historial Git, no valida credenciales ni garantiza cobertura completa. Los valores detectados se redactan."),
  authentication: pair("Only dedicated, authorized local test identities/flows are supported. Missing identity/session evidence or unsupported flows remain NOT_VERIFIED; status codes alone do not prove authentication security.", "Solo admite identidades y flujos locales de prueba autorizados. Sin evidencia de identidad/sesión o con flujos no soportados devuelve NOT_VERIFIED; un código HTTP por sí solo no demuestra seguridad."),
  api: pair("Read-only endpoint probes use GET/HEAD/OPTIONS even when a broader method is accepted by the static contract. HTTP 404 is inconclusive, while 401/403 are observed denials. These probes do not test state-changing methods or establish complete API authorization.", "Las pruebas de endpoints solo ejecutan GET/HEAD/OPTIONS aunque el contrato estático admita otros métodos. HTTP 404 es inconcluso; 401/403 son denegaciones observadas. No prueba métodos de escritura ni demuestra autorización integral de la API."),
  code: pair("Bounded line-pattern scanning, not whole-program taint analysis or confirmed exploit detection. Clean scans can remain NOT_VERIFIED. An external analyzer is an injectable host API, not a CLI flag or automatically installed tool.", "Escaneo acotado de patrones por línea, no análisis completo de flujo de datos ni prueba de explotación. Un escaneo limpio puede quedar NOT_VERIFIED. El analizador externo se inyecta por API; no existe un flag CLI que lo instale o active."),
  dependencies: pair("Offline npm manifest/lockfile review. No registry, npm audit, advisory download, semver-range vulnerability engine, or cryptographic attestation verification is invoked automatically. Exactly one package.json must be in the selected source scope.", "Revisión offline de manifiestos y lockfiles npm. No consulta registros, npm audit ni descarga avisos; tampoco resuelve rangos semver de vulnerabilidades ni verifica criptográficamente atestaciones. El alcance source debe contener exactamente un package.json."),
  web: pair("Bounded observations of explicitly allowed local HTTP/TLS endpoints. Headers, markers, and selected paths do not prove complete server hardening or exploit resistance.", "Observaciones acotadas de endpoints HTTP/TLS locales permitidos explícitamente. Las cabeceras, marcadores y rutas seleccionadas no demuestran protección integral del servidor ni resistencia a toda explotación."),
  monitoring: pair("Only supplied files/configuration and a local health response are observed. This does not integrate with monitoring vendors, prove alert delivery, or measure service availability over time.", "Solo observa archivos/configuración proporcionados y una respuesta de salud local. No integra proveedores de monitoreo, no demuestra entrega de alertas ni mide disponibilidad a lo largo del tiempo."),
  production: pair("Reviews supplied configuration/evidence, not a deployment platform. It neither performs a backup/restore nor verifies real operational readiness independently.", "Revisa configuración y evidencia proporcionadas, no una plataforma de despliegue. No ejecuta backups/restauraciones ni verifica de forma independiente la preparación operativa."),
};

/** Every ID has a concrete implemented observation and its important caveat, in both languages. */
export const VERIFIER_NOTES: Readonly<Record<string, Localized>> = {
  "secrets.hardcoded": pair("Searches credential-like assignments in local text files; a match does not prove the credential is valid or exploitable.", "Busca asignaciones con apariencia de credenciales en archivos de texto; una coincidencia no demuestra que sean válidas o explotables."),
  "secrets.environment": pair("Inspects environment-file content and supplied ignore/exposure context; an ignore rule does not prove a file was never committed.", "Inspecciona archivos de entorno y su contexto de exclusión/exposición; una regla de exclusión no demuestra que nunca se versionaron."),
  "secrets.frontend_exposure": pair("Looks for credential-like values in browser-facing source/assets. Select actual frontend/build files, not an unrelated directory.", "Busca valores con apariencia de credenciales en código o recursos del navegador. Selecciona archivos frontend/build reales, no una carpeta ajena."),
  "secrets.private_keys": pair("Detects private-key material markers; it does not test key validity or contact the associated service.", "Detecta marcadores de claves privadas; no prueba su validez ni contacta el servicio asociado."),
  "secrets.config_files": pair("Reviews supported configuration text for sensitive values; no remote configuration store is accessed.", "Revisa texto de configuración soportado en busca de valores sensibles; no accede a almacenes remotos de configuración."),
  "authentication.rate_limit": pair("Uses method, username/password field names, a dedicated identity, max_attempts, and window_seconds to observe a bounded login limit. It is not a load test.", "Usa método, nombres de campos de usuario/contraseña, identidad dedicada, max_attempts y window_seconds para observar un límite acotado de login. No es una prueba de carga."),
  "authentication.brute_force": pair("Exercises the supported bounded login flow with invalidPassword evidence and a known identity, rather than attacking real user accounts.", "Ejercita el flujo de login acotado con invalidPassword y una identidad conocida; no ataca cuentas reales."),
  "authentication.session_cookies": pair("Parses the named Set-Cookie entry for Secure, HttpOnly, and SameSite attributes. This does not prove session invalidation or all browser storage safety.", "Analiza la cookie indicada en Set-Cookie para Secure, HttpOnly y SameSite. No demuestra invalidación de sesión ni seguridad de todo el almacenamiento del navegador."),
  "authentication.token_security": pair("Reviews supported token storage/exposure patterns in supplied files or supported observations. It does not crack, validate, or enumerate tokens.", "Revisa patrones soportados de almacenamiento/exposición de tokens en archivos u observaciones disponibles. No descifra, valida ni enumera tokens."),
  "authentication.logout": pair("Uses sessionCookie and protectedPath from the identity fixture to compare access before and after logout. Missing fixture context is not a PASS.", "Usa sessionCookie y protectedPath de la identidad para comparar el acceso antes y después de logout. La falta de contexto no equivale a PASS."),
  "api.authentication_required": pair("Observes an anonymous read-only endpoint response and compares unauthenticated_denied. HTTP 404 is inconclusive, not proof of protection; 401/403 are observed denials. Server errors/ambiguous responses are also inconclusive.", "Observa una respuesta anónima de solo lectura y compara unauthenticated_denied. HTTP 404 es inconcluso, no prueba protección; 401/403 son denegaciones observadas. Los errores del servidor o respuestas ambiguas también son inconclusos."),
  "api.object_access": pair("Requires distinct test and owner aliases; verifies owner access then cross-user denial. Identical aliases are an unsupported flow.", "Requiere alias de prueba y propietario distintos; verifica acceso del propietario y denegación entre usuarios. Alias idénticos son un flujo no soportado."),
  "api.sensitive_data": pair("Inspects JSON object field names against sensitive_fields; it redacts values and field names in evidence and does not infer arbitrary business sensitivity.", "Inspecciona nombres de campos de objetos JSON frente a sensitive_fields; redacta nombres/valores en la evidencia y no deduce sensibilidad de negocio arbitraria."),
  "api.excessive_data": pair("Compares bounded nested JSON field paths with allowed_fields. Supply the full expected field paths; response values are not stored.", "Compara rutas de campos JSON anidados con allowed_fields. Proporciona las rutas completas esperadas; no almacena los valores de respuesta."),
  "api.transport_encryption": pair("HTTP is a transport failure; HTTPS checks actual TLS metadata and certificate trust. It does not prove encryption at rest.", "HTTP representa un fallo de transporte; HTTPS comprueba metadatos TLS y confianza del certificado. No demuestra cifrado en reposo."),
  "code.static_analysis": pair("Runs the selected built-in source rules. External findings, if injected by the host, are validated and downgraded from confirmed to suspected.", "Ejecuta las reglas de código seleccionadas. Los hallazgos externos inyectados por el host se validan y sus etiquetas de confirmación se reducen a sospechas."),
  "code.sql_injection": pair("Looks for unsafe-looking SQL construction near supported input patterns. It does not execute queries or prove exploitable data flow.", "Busca construcción SQL potencialmente insegura cerca de patrones de entrada soportados. No ejecuta consultas ni prueba un flujo explotable."),
  "code.xss": pair("Looks for supported untrusted-content/output patterns. It does not render payloads or prove every sanitization path.", "Busca patrones soportados de contenido no confiable y salida. No ejecuta payloads ni prueba todas las rutas de sanitización."),
  "code.command_injection": pair("Looks for supported input/command sink patterns without executing shell commands.", "Busca patrones de entrada y ejecución de comandos soportados sin ejecutar comandos de shell."),
  "code.cors": pair("Reviews unsafe-looking source CORS settings, not all deployed reverse-proxy behavior.", "Revisa configuraciones CORS sospechosas en código, no todo el comportamiento del proxy desplegado."),
  "dependencies.vulnerabilities": pair("Reads advisory_source with updatedAt and advisories[{id,package,version,severity}]. Snapshot age must be 0–30 days; exact locked versions are matched. No match is WARNING, not a complete clean audit.", "Lee advisory_source con updatedAt y advisories[{id,package,version,severity}]. Debe tener entre 0 y 30 días; compara versiones exactas del lockfile. Sin coincidencias devuelve WARNING, no una auditoría limpia completa."),
  "dependencies.lockfile": pair("Requires package-lock.json beside the single package.json in source. Compares exact dependency-range strings in the root lock entry; selecting only the lockfile omits the required manifest context.", "Requiere package-lock.json junto al único package.json del alcance. Compara strings exactos de rangos en la entrada raíz; seleccionar solo el lockfile omite el manifiesto necesario."),
  "dependencies.install_scripts": pair("Inspects lifecycle scripts in the supplied root manifest without running them. It does not inspect every installed package's script body.", "Inspecciona scripts de ciclo de vida del manifiesto raíz sin ejecutarlos. No inspecciona los scripts de cada paquete instalado."),
  "dependencies.integrity": pair("Checks supported hash-prefix metadata on HTTP-resolved lock entries. It does not download packages or recompute artifact hashes.", "Comprueba prefijos de hashes soportados en entradas HTTP del lockfile. No descarga paquetes ni recalcula hashes de archivos."),
  "dependencies.third_party": pair("Counts dependencies/devDependencies declared in the root manifest. The current adapter counts both; include_dev_dependencies does not provide a separate exclusion path.", "Cuenta dependencies/devDependencies declaradas en el manifiesto raíz. El adaptador actual cuenta ambas; include_dev_dependencies no implementa una exclusión separada."),
  "web.https": pair("Evaluates the configured protocol and available authorized TLS evidence; HTTPS does not certify application security.", "Evalúa el protocolo y evidencia TLS autorizada disponible; HTTPS no certifica la seguridad de la aplicación."),
  "web.security_headers": pair("Compares supported response headers (HSTS/CSP/nosniff) with expectations. Header presence is not a full CSP-policy analysis.", "Compara cabeceras soportadas (HSTS/CSP/nosniff) con expectativas. Su presencia no equivale a un análisis completo de la política CSP."),
  "web.public_resources": pair("Probes the explicit sensitive_paths list within the approved origin; it does not crawl arbitrary sites.", "Prueba la lista explícita sensitive_paths dentro del origen permitido; no rastrea sitios arbitrarios."),
  "web.debug_mode": pair("Reviews available debug markers in supplied source or supported local responses; no marker is not proof all debugging is disabled.", "Revisa marcadores debug en archivos o respuestas locales soportadas; no encontrar uno no prueba que todo debug esté deshabilitado."),
  "web.error_disclosure": pair("Inspects bounded local responses for internal error details without storing raw bodies.", "Inspecciona respuestas locales acotadas en busca de detalles internos de errores sin guardar cuerpos en bruto."),
  "monitoring.security_logs": pair("Counts sampled authentication/access-denial/security-event markers in selected files. No sampled event is insufficient evidence, not proof logging is absent everywhere.", "Cuenta marcadores de autenticación, acceso denegado y eventos de seguridad en archivos. Sin eventos muestreados la evidencia es insuficiente, no prueba ausencia global de logs."),
  "monitoring.sensitive_logs": pair("Searches selected log/text files with enabled token/password/personal-data detectors. Explicitly enable the detectors you need.", "Busca en archivos log/texto con detectores de tokens, contraseñas y datos personales habilitados. Activa explícitamente los detectores necesarios."),
  "monitoring.exception_handling": pair("Reviews supported source/log patterns for exposed stack traces. WARNING indicates suspected disclosure; no exception is deliberately triggered.", "Revisa patrones soportados de código/logs para detectar trazas expuestas. WARNING indica sospecha de exposición; no provoca excepciones deliberadamente."),
  "monitoring.alerts": pair("Reads evidence_ref JSON with enabled:boolean and channels:array. Channels must be nonempty strings. Configured alerts are WARNING because delivery is not tested; disabled/empty channels fail.", "Lee JSON evidence_ref con enabled:boolean y channels:array. Los canales deben ser strings no vacíos. Una configuración válida es WARNING porque no prueba entrega; deshabilitado o sin canales falla."),
  "monitoring.health_check": pair("Uses GET/HEAD and compares the actual HTTP status with status_code. timeout_ms bounds the request including its response body, capped by the host request limit. A deadline produces NOT_VERIFIED/TIMEOUT.", "Usa GET/HEAD y compara el código HTTP real con status_code. timeout_ms limita la solicitud y su cuerpo, con el máximo del host como límite superior. El vencimiento produce NOT_VERIFIED/TIMEOUT."),
  "production.environment": pair("Requires NODE_ENV/APP_ENV/ENVIRONMENT plus a known DEBUG/APP_DEBUG/DEBUG_MODE value. Production with debug disabled satisfies the supported control.", "Requiere NODE_ENV/APP_ENV/ENVIRONMENT y DEBUG/APP_DEBUG/DEBUG_MODE reconocido. Entorno production con debug deshabilitado satisface el control soportado."),
  "production.debug": pair("Reads explicit debug config, or supported response markers if only target is supplied. A marker-free response can remain WARNING.", "Lee configuración debug explícita o marcadores de respuesta si solo se proporciona target. Una respuesta sin marcadores puede quedar WARNING."),
  "production.timeouts": pair("Checks REQUEST_TIMEOUT_MS/HTTP_TIMEOUT_MS/TIMEOUT_MS/REQUEST_TIMEOUT for an integer in 1–120000. It does not measure live timeout behavior.", "Comprueba REQUEST_TIMEOUT_MS/HTTP_TIMEOUT_MS/TIMEOUT_MS/REQUEST_TIMEOUT entero entre 1 y 120000. No mide el comportamiento real del timeout."),
  "production.retries": pair("Checks MAX_RETRIES/RETRY_COUNT/RETRIES in 0–5; positive retries also need positive RETRY_BACKOFF_MS/BACKOFF_MS. It does not invoke retry traffic.", "Comprueba MAX_RETRIES/RETRY_COUNT/RETRIES entre 0 y 5; reintentos positivos requieren RETRY_BACKOFF_MS/BACKOFF_MS positivo. No genera tráfico de reintentos."),
  "production.external_dependencies": pair("Reviews SERVICE/API/DATABASE/REDIS/BROKER_URL configuration for HTTP or embedded credentials. It does not contact or health-check those services.", "Revisa configuración SERVICE/API/DATABASE/REDIS/BROKER_URL para HTTP o credenciales incrustadas. No contacta esos servicios ni verifica su salud."),
};

const optionSamples: Readonly<Record<string, unknown>> = {
  method: "GET", username_field: "username", password_field: "password", test_identity: "reviewer", resource_owner: "owner", role: "guest", session_cookie: "session",
  max_attempts: 4, window_seconds: 60, recovery_path: "/recover", languages: ["typescript", "javascript"], lockfile: "package-lock.json", advisory_source: "evidence/advisories.json",
  package_manager: "npm", allowed_methods: ["GET"], sensitive_fields: ["password", "token"], allowed_fields: ["id", "name"], required_controls: ["environment", "debug"], timeout_ms: 3000,
  sensitive_paths: ["/.env"], source_map_paths: ["/app.js.map"], form_paths: ["/settings"], evidence_ref: "evidence/control.json",
};
const optional: Readonly<Record<string, readonly string[]>> = {
  "secrets.hardcoded": ["detect_credentials"], "secrets.environment": ["inspect_env_files", "inspect_gitignore"], "secrets.frontend_exposure": ["inspect_frontend"], "secrets.private_keys": ["detect_private_keys"], "secrets.config_files": ["inspect_config_files"],
  "authentication.token_security": ["inspect_frontend"], "authentication.session_cookies": ["method"],
  "dependencies.vulnerabilities": ["advisory_source"],
  "monitoring.sensitive_logs": ["detect_tokens", "detect_passwords", "detect_personal_data"], "monitoring.health_check": ["method"],
};
const endpoints: Readonly<Record<string, string>> = {
  "authentication.rate_limit": "/login", "authentication.brute_force": "/login", "authentication.session_cookies": "/session", "authentication.logout": "/logout",
};
export function inputFor(c: Contract): { source?: string; target?: string } {
  if (c.target === "required") {
    const tls = ["web.https", "api.transport_encryption"].includes(c.id);
    return { target: `${tls ? "https://127.0.0.1:3443" : "http://127.0.0.1:3000"}${endpoints[c.id] ?? "/"}` };
  }
  if (c.id === "monitoring.alerts") return { source: "." };
  const source = c.module === "dependencies" ? "." : c.module === "production" ? "config/production.json" : c.module === "monitoring" ? c.id === "monitoring.exception_handling" ? "src" : "logs/application.log" : c.id === "secrets.environment" ? "." : c.id === "secrets.frontend_exposure" ? "frontend" : c.id === "secrets.config_files" ? "config" : "src";
  return { source };
}
function exampleValue(name: string, field: Field, expectation: boolean, id: string): unknown {
  if (name === "evidence_ref") return "evidence/alerts.json";
  if (name === "method" && id.startsWith("authentication.") && id !== "authentication.session_cookies") return "POST";
  if (name === "access") return "DENY";
  if (name === "same_site") return "Lax";
  if (name === "status_code") return 200;
  if (!expectation && Object.hasOwn(optionSamples, name)) return optionSamples[name];
  if (field.allowedValues?.length) return field.allowedValues[0];
  if (field.type === "bool") return !/(?:exposed|public|enabled$)/.test(name) || name === "protection_enabled" || name === "csrf_protection_enabled";
  if (field.type === "int") return Math.max(field.min ?? 0, 0);
  if (field.type.endsWith("_list")) return [field.type === "int_list" ? 1 : field.type === "bool_list" ? true : "replace-me"];
  return "replace-me";
}
export function configurationFor(c: Contract): { options: Record<string, unknown>; expectations: Record<string, unknown> } {
  const options = Object.fromEntries(Object.entries(c.options).filter(([name, f]) => f.required || optional[c.id]?.includes(name)).map(([name, f]) => [name, exampleValue(name, f, false, c.id)]));
  const expectations = Object.fromEntries(Object.entries(c.expectations).map(([name, f]) => [name, exampleValue(name, f, true, c.id)]));
  return { options, expectations };
}
/** Creates one complete, schema-checked starter policy per ID; placeholders require real local evidence. */
export function policyFor(c: Contract): string {
  const inputs = inputFor(c), config = configurationFor(c);
  const bounds = new Set(Object.keys(config.expectations).filter(key => c.expectations[key]?.type === "int" && ["maximum", "minimum"].includes(c.expectations[key]?.comparison ?? "")));
  const lines = [...[...bounds].map(key => `let limit_${key} = ${JSON.stringify(config.expectations[key])};`), `let result = check "${c.id} review" {`, `  use ${c.id};`];
  if (inputs.source) lines.push(`  source ${JSON.stringify(inputs.source)};`);
  if (inputs.target) lines.push(`  target ${JSON.stringify(inputs.target)};`);
  for (const [section, entries] of [["options", config.options], ["expect", config.expectations]] as const) {
    if (!Object.keys(entries).length) continue;
    lines.push(`  ${section} {`);
    for (const [key, value] of Object.entries(entries)) lines.push(`    ${key}: ${section === "expect" && bounds.has(key) ? `limit_${key}` : JSON.stringify(value)};`);
    lines.push("  }");
  }
  lines.push("};", "print(result.status);", "print(result.reason);");
  return lines.join("\n");
}
export function commandFor(c: Contract): string {
  const input = inputFor(c);
  let command = `npx --no-install visionquest run security/${c.id}.vq --project-root .`;
  if (c.authorizationRequired) command += " --authorize";
  if (input.target) command += ` --allow-http --allow-origin ${new URL(input.target).origin}`;
  if (Object.hasOwn(c.options, "test_identity")) command += " --test-identities ./test-identities.json";
  return command;
}
