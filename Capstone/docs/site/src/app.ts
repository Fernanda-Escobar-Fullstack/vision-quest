import { FAMILY_GUIDANCE, SECTIONS, type Locale } from "./content.js";

import { MODULE_LIMITS, VERIFIER_NOTES, policyFor, commandFor, inputFor, configurationFor, type Contract, type Field } from "./reference.js";

import { FIELD_HELP_ES } from "./field-help.js";

const root = document.querySelector<HTMLElement>("#content")!;
const navigation = document.querySelector<HTMLElement>("#navigation")!;
const search = document.querySelector<HTMLInputElement>("#search")!;
const localeButton = document.querySelector<HTMLButtonElement>("#language")!;
const theme = document.querySelector<HTMLButtonElement>("#theme")!;
let locale: Locale = localStorage.getItem("visionQuest.locale") === "es" ? "es" : "en";
let contracts: Contract[] = [];
let observer: IntersectionObserver | undefined;
let languageReference: { grammar: string; keywords: string[]; tokens: string[]; cliHelp: string; integratedDemo?: {source:string;safe:string;unsafe:string} } | undefined;
function renderLanguageReference(): void {
  if (!languageReference) return;
  for (const [id, text] of [["full-grammar", languageReference.grammar], ["keyword-reference", languageReference.keywords.join(", ")], ["token-reference", languageReference.tokens.join(", ")], ["cli-help", languageReference.cliHelp], ["integrated-program",languageReference.integratedDemo?.source??""], ["integrated-safe",languageReference.integratedDemo?.safe??""], ["integrated-unsafe",languageReference.integratedDemo?.unsafe??""]]) {
    const node = document.getElementById(id); if (node) node.textContent = text;
  }
}

const ui = {
  en: { search: "Search syntax, verifier, target…", guide: "Developer guide · catalogue 40", offline: "Included in the CLI and extension", copy: "Copy", copied: "Copied", none: "None", required: "required", options: "Options", expect: "Expect", prerequisites: "What you need", example: "Starter policy", source: "Source", target: "Target", any: "Any input", authorization: "Authorization", yes: "yes", no: "no", authRequired: "required", authNotRequired: "not required", limitation: "Interpret results only within the supplied input and evidence. Missing prerequisites never produce an invented PASS.", loading: "Loading verifier contracts…" },
  es: { search: "Buscar sintaxis, verificador, objetivo…", guide: "Guía del desarrollador · catálogo 40", offline: "Incluida en CLI y extensión", copy: "Copiar", copied: "Copiado", none: "Ninguno", required: "requerido", options: "Opciones", expect: "Expectativas", prerequisites: "Qué necesitas", example: "Política inicial", source: "Fuente", target: "Objetivo", any: "Alguna entrada", authorization: "Autorización", yes: "sí", no: "no", authRequired: "requerida", authNotRequired: "no requerida", limitation: "Interpreta los resultados solo dentro de la entrada y evidencia proporcionadas. Los requisitos ausentes nunca producen un PASS inventado.", loading: "Cargando contratos de verificadores…" },
} as const;

const escape = (value: unknown) => String(value).replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll('"', "&quot;");
const fields = (title: string, values: Record<string, Field>) => {
  const entries = Object.entries(values), text = ui[locale];
  if (!entries.length) return `<div><h5>${title}</h5><p class="muted">${text.none}</p></div>`;
  return `<div><h5>${title}</h5>${entries.map(([name, item]) => `<p class="field"><code>${escape(name)}</code><span>${escape(item.type)}${item.required ? ` · ${text.required}` : ""}</span><small>${escape(locale === "es" ? FIELD_HELP_ES[name] ?? item.description : item.description)}${item.allowedValues ? ` · ${escape(item.allowedValues.join(", "))}` : ""}${item.comparison ? ` · ${escape(item.comparison)}` : ""}${item.min !== undefined ? ` · min ${item.min}` : ""}${item.max !== undefined ? ` · max ${item.max}` : ""}${item.minItems !== undefined ? ` · minItems ${item.minItems}` : ""}${item.maxItems !== undefined ? ` · maxItems ${item.maxItems}` : ""}</small></p>`).join("")}</div>`;
};

function requirement(value: string): string {
  if (locale === "en") return value;
  return ({required:"requerido", optional:"opcional", forbidden:"prohibido"} as Record<string,string>)[value] ?? value;
}

const moduleChoices: Readonly<Record<string, { en: string; es: string }>> = {
 secrets: {en:"Start with hardcoded for source credentials; choose private_keys for key material or environment for .env handling.",es:"Empieza con hardcoded para credenciales en código; elige private_keys para claves o environment para archivos .env."},
 authentication: {en:"Choose session_cookies for cookie settings, rate_limit for bounded login attempts, or logout; brute_force shares the bounded-attempt handler.",es:"Elige session_cookies para cookies, rate_limit para intentos de login acotados o logout; brute_force comparte la prueba de intentos acotados."},
 api: {en:"Choose authentication_required for anonymous access, object_access for ownership, or sensitive_data/excessive_data for JSON fields.",es:"Elige authentication_required para acceso anónimo, object_access para pertenencia de objetos o sensitive_data/excessive_data para campos JSON."},
 code: {en:"Start with static_analysis for supported patterns; choose sql_injection or xss when reviewing that specific concern.",es:"Empieza con static_analysis para patrones soportados; elige sql_injection o xss al revisar ese problema concreto."},
 dependencies: {en:"Choose lockfile for reproducibility, vulnerabilities for supplied advisories, or integrity for recorded package hashes.",es:"Elige lockfile para reproducibilidad, vulnerabilities para avisos suministrados o integrity para hashes registrados."},
 web: {en:"Choose security_headers for response headers, https for transport, or a named exposure check.",es:"Elige security_headers para cabeceras, https para transporte o un check de exposición específico."},
 monitoring: {en:"Choose sensitive_logs for secret patterns in logs, alerts for alert declarations, or health_check for a local endpoint.",es:"Elige sensitive_logs para patrones de secretos en logs, alerts para alertas declaradas o health_check para un endpoint local."},
 production: {en:"Choose environment or debug for explicit configuration; timeouts/retries inspect declared limits, not live timing.",es:"Elige environment o debug para configuración explícita; timeouts/retries revisan límites declarados, no tiempos reales."},
};
const codeCard = (source: string, language: string, label: string) => `<div class="code-card"><div class="code-head"><span>${escape(label)}</span><button class="copy" type="button">${ui[locale].copy}</button></div><pre><code class="language-${language}">${escape(source)}</code></pre></div>`;
function renderContracts(): void {
 const holder = document.querySelector<HTMLElement>("#verifier-reference");
 if (!holder) return;
 const text = ui[locale], en = locale === "en";
 if (!contracts.length) { holder.innerHTML = `<p class="loading">${text.loading}</p>`; return; }
 const modules = [...new Set(contracts.map(item => item.module))];
 const index = `<div class="module-index"><h3>${en?"Choose a module":"Elige un módulo"}</h3><p>${en?"Match the module to the question you want to answer. Then expand one verifier ID; start with its basic template.":"Elige el módulo según tu pregunta. Después abre un ID de verificador y empieza con su plantilla básica."}</p><ul>${modules.map(module=>`<li><a href="#module-${module}">${escape(FAMILY_GUIDANCE[module].title[locale])}</a> — ${contracts.filter(c=>c.module===module).length} ${en?"verifiers":"verificadores"}</li>`).join("")}</ul></div>`;
 holder.innerHTML = index + modules.map(module => {
  const guide = FAMILY_GUIDANCE[module], items = contracts.filter(item => item.module === module);
  return `<section class="family" id="module-${module}"><div class="family-title"><h3>${escape(guide.title[locale])}</h3></div><p>${escape(guide.purpose[locale])}</p><p>${items.length} ${en?"verifiers. How to choose:":"verificadores. Cómo elegir:"} ${escape(moduleChoices[module][locale])}</p>
   <details class="advanced"><summary>${en?"Module prerequisites and starter example":"Requisitos del módulo y ejemplo inicial"}</summary><p>${escape(guide.prerequisites[locale])}</p>${codeCard(guide.example,"vq",".vq")}</details>
   ${items.map(item=>{
    const notes=VERIFIER_NOTES[item.id], inputs=inputFor(item), config=configurationFor(item);
    const requirements = [
     inputs.source ? `${en?"Existing source":"Fuente existente"}: ${inputs.source}` : "",
     inputs.target ? `${en?"Running endpoint":"Endpoint activo"}: ${inputs.target}` : "",
     item.authorizationRequired ? `${en?"Explicit permission":"Permiso explícito"}: --authorize` : en?"No --authorize required by this contract":"Este contrato no exige --authorize",
     inputs.target ? `${en?"Network permission and local origin":"Permiso de red y origen local"}: --allow-http --allow-origin ${new URL(inputs.target).origin}` : "",
     Object.hasOwn(item.options,"test_identity") ? `${en?"Dedicated test account aliases":"Alias de cuentas de prueba"}: test-identities.json` : "",
    ].filter(Boolean);
    const replacements = [
     ...(inputs.source ? [`source ${JSON.stringify(inputs.source)} — ${en?"your existing file or folder inside --project-root":"tu archivo o carpeta existente dentro de --project-root"}`]:[]),
     ...(inputs.target ? [`target ${JSON.stringify(inputs.target)} — ${en?"your authorized local endpoint; update --allow-origin in the command too":"tu endpoint local autorizado; actualiza también --allow-origin en el comando"}`]:[]),
     ...Object.entries(config.options).map(([name,value])=>`${name}: ${JSON.stringify(value)} — ${locale==="es"?FIELD_HELP_ES[name]:item.options[name]!.description}`),
     ...Object.entries(config.expectations).map(([name,value])=>`expect ${name}: ${JSON.stringify(value)} — ${en?"your policy requirement":"el requisito de tu política"}: ${locale==="es"?FIELD_HELP_ES[name]:item.expectations[name]!.description}`),
    ];
    return `<details class="verifier" id="verifier-${escape(item.id.replaceAll(".","-"))}" data-contract="${escape((JSON.stringify(item)+JSON.stringify(notes)+guide.title.en+guide.title.es+commandFor(item)).toLowerCase())}"><summary><span><code>${escape(item.id)}</code><strong>${escape(en?item.name:notes.es.split(". ")[0])}</strong></span></summary><div class="verifier-body">
     <h4>${en?"What does it check?":"¿Qué comprueba?"}</h4><p>${escape(notes[locale])}</p>
     <h4>${en?"What does it need?":"¿Qué necesita?"}</h4><ul>${requirements.map(x=>`<li>${escape(x)}</li>`).join("")}</ul><p>${escape(guide.prerequisites[locale])}</p>
     <h4>${en?"What should you change?":"¿Qué debes cambiar?"}</h4><p>${en?"Save the policy under the exact filename shown in the command. Adapt these sample values; keep field names and types unchanged. Evidence paths are relative to --project-root.":"Guarda la política con el nombre exacto que muestra el comando. Adapta estos valores de ejemplo; conserva nombres y tipos. Las rutas de evidencia son relativas a --project-root."}</p><ul>${replacements.map(x=>`<li>${escape(x)}</li>`).join("")}</ul>
     <h4>${en?".vq code":"Código .vq"}</h4>${codeCard(policyFor(item),"vq",".vq")}
     <h4>${en?"How do you run it?":"¿Cómo ejecutarlo?"}</h4>${codeCard(commandFor(item),"shell","Terminal")}
     <h4>${en?"What does the result mean?":"¿Qué significa el resultado?"}</h4><p>${en?"The template prints status and reason. PASS means the observed control met the stated rule; FAIL reports an observed violation. WARNING asks for review, NOT_VERIFIED means the check could not establish a result, and NOT_APPLICABLE means it does not apply. Not every check returns every status.":"La plantilla imprime status y reason. PASS indica que el control observado cumplió la regla; FAIL informa una violación observada. WARNING requiere revisión, NOT_VERIFIED indica que no pudo establecer un resultado y NOT_APPLICABLE que el control no aplica. No todos los checks producen todos los estados."}</p><p class="limitation">${escape(MODULE_LIMITS[item.module][locale])}</p><p>${text.limitation} <a href="#reports">${en?"Read the result guide":"Consulta la guía de resultados"}</a>.</p>
     <details class="advanced"><summary>${en?"Advanced reference: all options, expectations and constraints":"Referencia avanzada: opciones, expectativas y restricciones"}</summary><p>${escape(en?item.description:notes.es)}</p><p class="requirements"><b>${text.source}:</b> ${escape(requirement(item.source))} · <b>${text.target}:</b> ${escape(requirement(item.target))} · <b>${text.any}:</b> ${item.requireAnyInput?text.yes:text.no} · <b>${text.authorization}:</b> ${item.authorizationRequired?text.authRequired:text.authNotRequired}</p><div class="field-grid">${fields(text.options,item.options)}${fields(text.expect,item.expectations)}</div><p>${en?"Templates are validated for syntax, semantics and runtime request schemas. They do not create evidence or start test services.":"Las plantillas se validan en sintaxis, semántica y esquema real de solicitud. No crean evidencia ni inician servicios de prueba."}</p></details>
    </div></details>`;
   }).join("")}</section>`;
 }).join("");
 applySearch();
 revealAnchor();
}

function watchSections(): void {
  observer?.disconnect();
  observer = new IntersectionObserver(entries => {
    for (const entry of entries) if (entry.isIntersecting) {
      navigation.querySelectorAll("a").forEach(link => link.classList.toggle("active", link.getAttribute("href") === `#${entry.target.id}`));
    }
  }, { rootMargin: "-20% 0px -70%" });
  root.querySelectorAll("article").forEach(item => observer?.observe(item));
}

function render(): void {
  const text = ui[locale];
  document.documentElement.lang = locale;
  search.placeholder = text.search;
  document.querySelector("label[for=search]")!.textContent = locale === "en" ? "Search documentation" : "Buscar documentación";
  document.querySelector(".skip")!.textContent = locale === "en" ? "Skip to content" : "Saltar al contenido";
  navigation.setAttribute("aria-label", locale === "en" ? "Documentation" : "Documentación");
  theme.setAttribute("aria-label", document.documentElement.dataset.theme === "light" ? (locale === "en" ? "Use dark theme" : "Usar tema oscuro") : (locale === "en" ? "Use light theme" : "Usar tema claro"));
  localeButton.textContent = locale === "en" ? "ES" : "EN";
  localeButton.setAttribute("aria-label", locale === "en" ? "Cambiar a español" : "Switch to English");
  document.querySelector<HTMLElement>("#guide-label")!.textContent = text.guide;
  document.querySelector<HTMLElement>("#offline-label")!.textContent = text.offline;
  root.innerHTML = SECTIONS.map(section => `<article id="${section.id}" data-search="${escape((section.title.en + " " + section.title.es).toLowerCase())}"><p class="eyebrow">${section.eyebrow[locale]}</p>${section.html[locale]}</article>`).join("");
  navigation.innerHTML = SECTIONS.map((section, index) => `${index===0?`<p class="nav-group">${locale==="en"?"Learn step by step":"Aprende paso a paso"}</p>`:index===9?`<p class="nav-group">${locale==="en"?"Tools and reference":"Herramientas y referencia"}</p>`:""}<a href="#${section.id}" class="${index === 0 ? "active" : ""}"><span>${String(index + 1).padStart(2, "0")}</span>${section.title[locale]}</a>`).join("");
  renderContracts();
  renderLanguageReference();
  search.dispatchEvent(new Event("input"));
  watchSections();
}

document.addEventListener("click", event => {
  const button = (event.target as HTMLElement).closest<HTMLButtonElement>(".copy");
  if (!button) return;
  const source = button.closest(".code-card")?.querySelector("code")?.textContent ?? "";
  void navigator.clipboard.writeText(source).then(() => {
    button.textContent = ui[locale].copied;
    setTimeout(() => button.textContent = ui[locale].copy, 1200);
  });
});

function applySearch(): void {
 const query = search.value.trim().toLowerCase();
 for (const article of root.querySelectorAll<HTMLElement>("article")) article.hidden = !!query && !article.textContent?.toLowerCase().includes(query);
 for (const contract of root.querySelectorAll<HTMLElement>(".verifier")) contract.hidden = !!query && !contract.dataset.contract?.includes(query);
 for (const family of root.querySelectorAll<HTMLElement>(".family")) family.hidden = !!query && !family.querySelector(".verifier:not([hidden])");
 const count=root.querySelectorAll(".verifier:not([hidden])").length;
 const status=document.querySelector<HTMLElement>("#search-status");
 if(status) status.textContent=query?(locale==="en"?`${count} matching verifiers. Sections also match their visible text.`:`${count} verificadores coincidentes. También se buscan textos de secciones.`):"";
}
search.addEventListener("input", applySearch);
function revealAnchor(): void {
 const id = location.hash.slice(1);
 const target = document.getElementById(id);
 if (!target) return;
 let node: HTMLElement | null = target;
 while (node) { if(node instanceof HTMLDetailsElement) node.open=true; node=node.parentElement; }
 target.scrollIntoView({block:"start"});
}
window.addEventListener("hashchange", revealAnchor);

localeButton.addEventListener("click", () => {
  locale = locale === "en" ? "es" : "en";
  localStorage.setItem("visionQuest.locale", locale);
  render();
});

theme.addEventListener("click", () => {
  const next = document.documentElement.dataset.theme === "light" ? "dark" : "light";
  document.documentElement.dataset.theme = next;
  localStorage.setItem("visionQuest.theme", next);
  theme.setAttribute("aria-label", next === "light" ? (locale === "en" ? "Use dark theme" : "Usar tema oscuro") : (locale === "en" ? "Use light theme" : "Usar tema claro"));
});

async function loadContracts(): Promise<void> {
  try {
    const response = await fetch(document.body.dataset.contracts ?? "./verifiers.json");
    if (!response.ok) throw new Error("Catalogue unavailable");
    contracts = await response.json() as Contract[];
  } catch {
    const holder = document.querySelector("#verifier-reference");
    if (holder) holder.textContent = locale === "es" ? "No se pudo cargar el catálogo. Reinstala la distribución." : "Unable to load the catalogue. Reinstall the distribution.";
    return;
  }
  renderContracts();
}

if (localStorage.getItem("visionQuest.theme") === "light") document.documentElement.dataset.theme = "light";
render();
void loadContracts();
void fetch(document.body.dataset.language ?? "./language.json").then(response => { if (!response.ok) throw new Error("Reference unavailable"); return response.json(); }).then(data => { languageReference = data; renderLanguageReference(); }).catch(() => {
  const node = document.getElementById("full-grammar");
  if (node) node.textContent = locale === "es" ? "Referencia no disponible. Reinstala el paquete completo." : "Reference unavailable. Reinstall the complete package.";
});
