import * as vscode from "vscode";
import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import { access, mkdir, readFile, writeFile } from "node:fs/promises";
import { basename, dirname, extname, join, relative, resolve } from "node:path";
import { randomBytes } from "node:crypto";

type Target = "interpreter" | "c" | "x86" | "wasm";
interface Contract { id: string; name: string; description: string }
interface CliResult { code: number; stdout: string; stderr: string }
interface ReportEvidence { ref: string; note: string; location?: string }
interface ReportFinding { id: string; severity: string; explanation: string; evidenceRefs: string[] }
interface ReportCheck { checkId: string; name: string; verifierId: string; status: string; executionStatus: string; findingsCount: string; severity?: string; findings: ReportFinding[]; evidenceRefs: string[]; explanation: string; limitations: string[]; reason?: string }
interface AnalysisReport { analysisId: string; createdAt: string; sourceName: string; summary: { totalChecks: number; statuses: Record<string, number>; steps: number; iterations: number }; checks: ReportCheck[]; evidence: ReportEvidence[] }

class WorkspaceState {
  active?: vscode.Uri;
  latestReport?: vscode.Uri;
  target: Target;
  optimize: boolean;
  constructor(private readonly context: vscode.ExtensionContext) {
    const configured = vscode.workspace.getConfiguration("visionQuest");
    this.target = context.workspaceState.get<Target>("target", configured.get<Target>("target", "interpreter"));
    this.optimize = context.workspaceState.get<boolean>("optimize", configured.get<boolean>("optimize", false));
  }
  async setTarget(value: Target): Promise<void> { this.target = value; await this.context.workspaceState.update("target", value); }
  async setOptimize(value: boolean): Promise<void> { this.optimize = value; await this.context.workspaceState.update("optimize", value); }
}

class DashboardProvider implements vscode.TreeDataProvider<vscode.TreeItem> {
  private readonly changed = new vscode.EventEmitter<void>(); readonly onDidChangeTreeData = this.changed.event;
  constructor(private readonly state: WorkspaceState) {}
  refresh(): void { this.changed.fire(); }
  getTreeItem(item: vscode.TreeItem): vscode.TreeItem { return item; }
  getChildren(): vscode.TreeItem[] {
    const root = vscode.workspace.workspaceFolders?.[0];
    const rows: Array<[string, string, string, vscode.ThemeIcon]> = [
      ["Workspace", root?.name ?? "No folder open", "", new vscode.ThemeIcon("root-folder")],
      ["Active program", this.state.active ? basename(this.state.active.fsPath) : "Select a .vq file", "visionQuest.selectProgram", new vscode.ThemeIcon("file-code")],
      ["Execution target", this.state.target, "visionQuest.selectTarget", new vscode.ThemeIcon("server-process")],
      ["Optimization", this.state.optimize ? "enabled" : "disabled", "visionQuest.toggleOptimization", new vscode.ThemeIcon("symbol-operator")],
      ["Run analysis", "", "visionQuest.run", new vscode.ThemeIcon("play")],
      ["Build artifact", "", "visionQuest.build", new vscode.ThemeIcon("tools")],
      ["Latest report", this.state.latestReport ? basename(this.state.latestReport.fsPath) : "none", "visionQuest.openReport", new vscode.ThemeIcon("shield")],
      ["Developer guide", "offline", "visionQuest.openDocs", new vscode.ThemeIcon("book")],
    ];
    return rows.map(([label, description, command, icon]) => { const item = new vscode.TreeItem(label); item.description = description; item.iconPath = icon; if (command) item.command = { command, title: label }; return item; });
  }
}

class ProgramsProvider implements vscode.TreeDataProvider<vscode.Uri> {
  private readonly changed = new vscode.EventEmitter<void>(); readonly onDidChangeTreeData = this.changed.event;
  refresh(): void { this.changed.fire(); }
  getTreeItem(uri: vscode.Uri): vscode.TreeItem { const item = new vscode.TreeItem(vscode.workspace.asRelativePath(uri)); item.resourceUri = uri; item.command = { command: "vscode.open", title: "Open", arguments: [uri] }; item.iconPath = new vscode.ThemeIcon("file-code"); return item; }
  async getChildren(): Promise<vscode.Uri[]> { return vscode.workspace.findFiles("**/*.vq", "**/{node_modules,.git,.visionquest}/**", 500); }
}

function workspaceRoot(uri?: vscode.Uri): string | undefined { return (uri ? vscode.workspace.getWorkspaceFolder(uri) : undefined)?.uri.fsPath ?? vscode.workspace.workspaceFolders?.[0]?.uri.fsPath; }
async function exists(path: string): Promise<boolean> { try { await access(path); return true; } catch { return false; } }

export async function activate(context: vscode.ExtensionContext): Promise<void> {
  const output = vscode.window.createOutputChannel("Vision Quest");
  const diagnostics = vscode.languages.createDiagnosticCollection("visionquest");
  const state = new WorkspaceState(context), dashboard = new DashboardProvider(state), programs = new ProgramsProvider();
  const contracts = JSON.parse(await readFile(vscode.Uri.joinPath(context.extensionUri, "media", "verifiers.json").fsPath, "utf8")) as Contract[];
  context.subscriptions.push(output, diagnostics, vscode.window.registerTreeDataProvider("visionQuest.workspace", dashboard), vscode.window.registerTreeDataProvider("visionQuest.programs", programs));

  const pickProgram = async (preferred?: vscode.Uri): Promise<vscode.Uri | undefined> => {
    if (preferred?.fsPath.endsWith(".vq")) state.active = preferred;
    else if (vscode.window.activeTextEditor?.document.languageId === "visionquest") state.active = vscode.window.activeTextEditor.document.uri;
    if (state.active) return state.active;
    const files = await vscode.workspace.findFiles("**/*.vq", "**/{node_modules,.git,.visionquest}/**", 500);
    const picked = await vscode.window.showQuickPick(files.map(uri => ({ label: vscode.workspace.asRelativePath(uri), uri })), { title: "Select active Vision Quest program" });
    state.active = picked?.uri; dashboard.refresh(); return state.active;
  };

  const cli = (uri: vscode.Uri): { node: string; entry: string; bundledEntry: string; root: string } | undefined => {
    const root = workspaceRoot(uri); if (!root) return undefined;
    const config = vscode.workspace.getConfiguration("visionQuest", uri);
    const workspaceEntry = resolve(root, config.get<string>("cliPath", "src/cli/visionquest.ts"));
    const bundledEntry = vscode.Uri.joinPath(context.extensionUri, "media", "toolchain", "src", "cli", "visionquest.ts").fsPath;
    return { root, node: config.get<string>("nodePath", "node"), entry: workspaceEntry, bundledEntry };
  };

  const runProcess = async (command: string, args: readonly string[], cwd: string, token?: vscode.CancellationToken): Promise<CliResult> => new Promise(resolveResult => {
    output.appendLine(`\n$ ${command} ${args.map(value => value.includes(" ") ? JSON.stringify(value) : value).join(" ")}`);
    const child: ChildProcessWithoutNullStreams = spawn(command, [...args], { cwd, shell: false, windowsHide: true, env: { ...process.env, FORCE_COLOR: "0" } });
    let stdout = "", stderr = "";
    child.stdout.on("data", chunk => { const text = String(chunk); stdout += text; output.append(text); });
    child.stderr.on("data", chunk => { const text = String(chunk); stderr += text; output.append(text); });
    child.on("error", error => { stderr += (error as NodeJS.ErrnoException).code === "ENOENT" ? "DEPENDENCY_NOT_FOUND" : "PROCESS_START_FAILED"; });
    child.on("close", code => resolveResult({ code: code ?? 2, stdout, stderr }));
    token?.onCancellationRequested(() => child.kill("SIGTERM"));
  });

  const validate = async (document: vscode.TextDocument): Promise<void> => {
    if (document.languageId !== "visionquest" || document.isUntitled) return;
    const command = cli(document.uri); if (!command) return;
    if (!await exists(command.entry)) command.entry = command.bundledEntry;
    const result = await runProcess(command.node, ["--experimental-strip-types", command.entry, "optimize", document.uri.fsPath, "--no-optimize", "--project-root", command.root], command.root);
    const items: vscode.Diagnostic[] = [];
    for (const line of result.stderr.split(/\r?\n/)) {
      const match = line.match(/:(\d+):(\d+):\s*([A-Z][A-Z0-9_]+)(?::\s*(.*))?$/);
      if (!match) continue;
      const start = new vscode.Position(Math.max(0, Number(match[1]) - 1), Math.max(0, Number(match[2]) - 1));
      const range = document.getWordRangeAtPosition(start) ?? new vscode.Range(start, start.translate(0, 1));
      const item = new vscode.Diagnostic(range, match[4] || match[3], vscode.DiagnosticSeverity.Error); item.code = match[3]; item.source = "Vision Quest"; items.push(item);
    }
    diagnostics.set(document.uri, items);
  };

  const execute = async (mode: "run" | "build", preferred?: vscode.Uri): Promise<void> => {
    const file = await pickProgram(preferred); if (!file) return;
    const command = cli(file); if (!command) return;
    if (!await exists(command.entry)) command.entry = command.bundledEntry;
    if (!await exists(command.entry)) { void vscode.window.showErrorMessage("Vision Quest CLI is missing from both the workspace and extension package."); return; }
    const source = await readFile(file.fsPath, "utf8");
    const hasChecks = /\bcheck\s+"/.test(source);
    let authorized = false;
    if (hasChecks && mode === "run") {
      const answer = await vscode.window.showWarningMessage("This program contains security checks. Run only against a workspace and systems you are authorized to test.", { modal: true }, "I am authorized");
      if (answer !== "I am authorized") return;
      authorized = true;
    }
    if (mode === "build" && state.target === "interpreter") { void vscode.window.showInformationMessage("The interpreter executes an AST and has no compiled artifact. Select C, x86, or WASM."); return; }
    const extension = state.target === "c" ? ".c" : state.target === "x86" ? ".s" : ".wat";
    const buildDir = join(command.root, ".visionquest", "build");
    await mkdir(buildDir, { recursive: true });
    const args = ["--experimental-strip-types", command.entry, mode, file.fsPath, "--target", state.target, "--project-root", command.root];
    if (mode === "build") args.push("--output", join(buildDir, basename(file.fsPath, ".vq") + extension), "--compile");
    if (state.optimize) args.push("--optimize");
    if (hasChecks && mode === "build") args.push("--security-mode", "live");
    if (authorized) args.push("--authorize");
    output.show(true);
    const result = await vscode.window.withProgress({ location: vscode.ProgressLocation.Notification, title: `${mode === "run" ? "Running" : "Building"} ${basename(file.fsPath)} for ${state.target}`, cancellable: true }, (_progress, token) => runProcess(command.node, args, command.root, token));
    const id = result.stdout.match(/Analysis ID:\s*([0-9a-f-]{36})/i)?.[1];
    const reportDir = result.stdout.match(/Report:\s*(.+)/)?.[1]?.trim();
    if (id && reportDir) state.latestReport = vscode.Uri.file(join(reportDir, `${id}.json`));
    dashboard.refresh(); programs.refresh();
    if (result.code === 0) void vscode.window.showInformationMessage(`Vision Quest ${mode} completed for ${state.target}.`);
    else if (result.code === 3) void vscode.window.showWarningMessage("Vision Quest completed with unverified checks. Review the report.");
    else void vscode.window.showErrorMessage(`Vision Quest stopped with exit code ${result.code}. See the output channel.`);
  };

  const register = (id: string, callback: (...args: unknown[]) => unknown) => context.subscriptions.push(vscode.commands.registerCommand(id, callback));
  register("visionQuest.newRule", async () => {
    const root = workspaceRoot(); if (!root) return;
    const name = await vscode.window.showInputBox({ title: "New Vision Quest rule", prompt: "Workspace-relative .vq path", value: "security.vq", validateInput: value => value.endsWith(".vq") && !value.includes("..") ? undefined : "Use a safe workspace-relative .vq path" });
    if (!name) return; const path = resolve(root, name); if (relative(root, path).startsWith("..")) return;
    await mkdir(dirname(path), { recursive: true });
    if (!await exists(path)) await writeFile(path, 'let ready = true;\nprint("Vision Quest policy ready");\nassert(ready);\n');
    state.active = vscode.Uri.file(path); dashboard.refresh(); programs.refresh(); await vscode.window.showTextDocument(state.active);
  });
  register("visionQuest.selectProgram", async () => { state.active = undefined; await pickProgram(); dashboard.refresh(); });
  register("visionQuest.selectTarget", async () => { const value = await vscode.window.showQuickPick(["interpreter", "c", "x86", "wasm"], { title: "Vision Quest execution target" }); if (value) { await state.setTarget(value as Target); dashboard.refresh(); } });
  register("visionQuest.toggleOptimization", async () => { await state.setOptimize(!state.optimize); dashboard.refresh(); void vscode.window.showInformationMessage(`Vision Quest optimization ${state.optimize ? "enabled" : "disabled"}.`); });
  register("visionQuest.run", (value?: unknown) => execute("run", value instanceof vscode.Uri ? value : undefined));
  register("visionQuest.build", () => execute("build"));
  register("visionQuest.validate", async () => { const file = await pickProgram(); if (file) { const doc = await vscode.workspace.openTextDocument(file); await validate(doc); void vscode.window.showInformationMessage(diagnostics.get(file)?.length ? "Vision Quest found diagnostics." : "Vision Quest program is valid."); } });
  register("visionQuest.openGenerated", async () => { const root = workspaceRoot(); if (!root) return; const files = await vscode.workspace.findFiles(new vscode.RelativePattern(root, ".visionquest/build/**/*.{c,s,wat,wasm,json}"), undefined, 100); const pick = await vscode.window.showQuickPick(files.map(uri => ({ label: vscode.workspace.asRelativePath(uri), uri })), { title: "Open generated Vision Quest artifact" }); if (pick) await vscode.commands.executeCommand("vscode.open", pick.uri); });
  register("visionQuest.openReport", async () => { if (state.latestReport && await exists(state.latestReport.fsPath)) await openSecurityReport(state.latestReport, workspaceRoot(state.latestReport)); else void vscode.window.showInformationMessage("Run an interpreter analysis first; compiled targets print shared results but do not persist a new report."); });
  register("visionQuest.openDocs", () => openDocumentation(context));
  register("visionQuest.checkDependencies", async () => { const root = workspaceRoot(); if (!root) return; const config = vscode.workspace.getConfiguration("visionQuest"); const node = await runProcess(config.get("nodePath", "node"), ["--version"], root); const cc = await runProcess("cc", ["--version"], root); output.show(true); void vscode.window.showInformationMessage(`Node: ${node.code === 0 ? node.stdout.trim() : "missing"}; native compiler: ${cc.code === 0 ? "available" : "missing"}; WASM builder: bundled.`); });
  register("visionQuest.refresh", () => { dashboard.refresh(); programs.refresh(); });

  context.subscriptions.push(vscode.workspace.onDidSaveTextDocument(validate), vscode.workspace.onDidOpenTextDocument(validate));
  context.subscriptions.push(vscode.languages.registerCompletionItemProvider("visionquest", {
    provideCompletionItems() { return ["let", "if", "else", "while", "print", "assert", "check", "use", "source", "target", "options", "expect", "true", "false", ...contracts.map(item => item.id)].map(label => { const item = new vscode.CompletionItem(label, label.includes(".") ? vscode.CompletionItemKind.Function : vscode.CompletionItemKind.Keyword); const contract = contracts.find(value => value.id === label); if (contract) item.documentation = new vscode.MarkdownString(`**${contract.name}**\n\n${contract.description}`); return item; }); },
  }, "."));
  context.subscriptions.push(vscode.languages.registerHoverProvider("visionquest", { provideHover(document, position) { const range = document.getWordRangeAtPosition(position, /[a-z_]+\.[a-z_]+/i); const value = range && document.getText(range); const contract = contracts.find(item => item.id === value); return contract ? new vscode.Hover(new vscode.MarkdownString(`**${contract.id} — ${contract.name}**\n\n${contract.description}`), range) : undefined; } }));
  const version = String(context.extension.packageJSON.version ?? "0");
  if (context.globalState.get<string>("visionQuest.guideVersion") !== version) {
    await context.globalState.update("visionQuest.guideVersion", version);
    setTimeout(() => void openDocumentation(context), 350);
  }
}

async function openDocumentation(context: vscode.ExtensionContext): Promise<void> {
  const panel = vscode.window.createWebviewPanel("visionQuest.docs", "Vision Quest Developer Guide", vscode.ViewColumn.One, { enableScripts: true, retainContextWhenHidden: true, localResourceRoots: [vscode.Uri.joinPath(context.extensionUri, "media")] });
  const media = vscode.Uri.joinPath(context.extensionUri, "media"), docs = vscode.Uri.joinPath(media, "docs");
  let html = await readFile(vscode.Uri.joinPath(docs, "index.html").fsPath, "utf8");
  const uri = (name: string) => panel.webview.asWebviewUri(vscode.Uri.joinPath(docs, name)).toString();
  html = html.replace("./styles.css", uri("styles.css")).replace("./verifiers.json", panel.webview.asWebviewUri(vscode.Uri.joinPath(media, "verifiers.json")).toString()).replace("./vision-quest-transparent.png", uri("vision-quest-transparent.png")).replace("./language.json", uri("language.json")).replace("./app.js", uri("app.js"));
  const nonce = randomBytes(16).toString("base64");
  html = html.replace("<head>", `<head><meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src ${panel.webview.cspSource}; style-src ${panel.webview.cspSource}; script-src 'nonce-${nonce}' ${panel.webview.cspSource}; connect-src ${panel.webview.cspSource};">`).replace("<script type=\"module\"", `<script nonce="${nonce}" type="module"`);
  panel.webview.html = html;
}

async function openSecurityReport(uri: vscode.Uri, root: string | undefined): Promise<void> {
  const report = JSON.parse(await readFile(uri.fsPath, "utf8")) as AnalysisReport;
  const panel = vscode.window.createWebviewPanel("visionQuest.report", `Vision Quest Report · ${report.sourceName}`, vscode.ViewColumn.One, { enableScripts: true });
  const safe = (value: unknown) => String(value).replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll('"', "&quot;");
  const nonce = randomBytes(16).toString("base64");
  const evidence = new Map(report.evidence.map(item => [item.ref, item]));
  const cards = report.checks.map(check => `<section class="check ${safe(check.status.toLowerCase())}"><header><div><code>${safe(check.verifierId)}</code><h2>${safe(check.name)}</h2></div><strong>${safe(check.status)}</strong></header><p>${safe(check.explanation)}</p><dl><div><dt>Execution</dt><dd>${safe(check.executionStatus)}</dd></div><div><dt>Findings</dt><dd>${safe(check.findingsCount)}</dd></div><div><dt>Severity</dt><dd>${safe(check.severity ?? "—")}</dd></div></dl>${check.reason ? `<p class="reason">Reason: ${safe(check.reason)}</p>` : ""}${check.findings.map(finding => `<article><b>${safe(finding.severity)}</b> ${safe(finding.explanation)}</article>`).join("")}<h3>Evidence</h3>${check.evidenceRefs.map(ref => { const item = evidence.get(ref); return item ? `<p class="evidence"><span>${safe(item.note)}</span>${item.location ? `<button data-location="${safe(item.location)}">Open ${safe(item.location)}</button>` : ""}</p>` : ""; }).join("")}${check.limitations.length ? `<h3>Limitations</h3><ul>${check.limitations.map(item => `<li>${safe(item)}</li>`).join("")}</ul>` : ""}</section>`).join("");
  panel.webview.html = `<!doctype html><html><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'nonce-${nonce}'; script-src 'nonce-${nonce}'"><meta name="viewport" content="width=device-width,initial-scale=1"><style nonce="${nonce}">:root{color-scheme:light dark;font:14px/1.55 var(--vscode-font-family);color:var(--vscode-foreground);background:var(--vscode-editor-background)}body{max-width:920px;margin:0 auto;padding:2rem}.hero{padding:1.5rem;background:var(--vscode-sideBar-background);border-radius:12px}.summary{display:flex;flex-wrap:wrap;gap:.6rem}.summary span{padding:.4rem .7rem;border:1px solid var(--vscode-panel-border);border-radius:99px}.check{margin:1rem 0;padding:1.2rem;border:1px solid var(--vscode-panel-border);border-left:4px solid var(--vscode-descriptionForeground);border-radius:10px}.check.pass{border-left-color:#35c69a}.check.fail{border-left-color:#f14c67}.check.warning{border-left-color:#cca700}.check header{display:flex;justify-content:space-between;gap:1rem}.check h2{margin:.2rem 0}.check header strong{font-size:1.1rem}dl{display:flex;gap:2rem}dt{color:var(--vscode-descriptionForeground);font-size:.75rem}dd{margin:0}.evidence{display:flex;justify-content:space-between;gap:1rem;padding:.55rem;background:var(--vscode-textBlockQuote-background)}button{border:0;color:var(--vscode-textLink-foreground);background:transparent;cursor:pointer}article,.reason{padding:.6rem;border-left:2px solid var(--vscode-panel-border)}</style></head><body><div class="hero"><p>Analysis ${safe(report.analysisId)}</p><h1>${safe(report.sourceName)}</h1><p>${safe(new Date(report.createdAt).toLocaleString())} · ${report.summary.totalChecks} checks · ${report.summary.steps} steps · ${report.summary.iterations} iterations</p><div class="summary">${Object.entries(report.summary.statuses).map(([status, count]) => `<span>${safe(status)}: ${count}</span>`).join("")}</div></div>${cards}<script nonce="${nonce}">const vscode=acquireVsCodeApi();document.addEventListener('click',event=>{const button=event.target.closest('button[data-location]');if(button)vscode.postMessage({type:'openLocation',location:button.dataset.location})})</script></body></html>`;
  panel.webview.onDidReceiveMessage(async message => {
    if (message?.type !== "openLocation" || typeof message.location !== "string" || !root) return;
    const match = message.location.match(/^(.+):(\d+)$/); if (!match) return;
    const file = resolve(root, match[1]), relativePath = relative(root, file);
    if (relativePath.startsWith("..") || relativePath === "" || !await exists(file)) return;
    const document = await vscode.workspace.openTextDocument(file); const editor = await vscode.window.showTextDocument(document); const line = Math.max(0, Number(match[2]) - 1); editor.selection = new vscode.Selection(line, 0, line, 0); editor.revealRange(new vscode.Range(line, 0, line, 0));
  });
}

export function deactivate(): void {}
