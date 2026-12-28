const run = document.getElementById("run");
const status = document.getElementById("status");
const output = document.getElementById("output");
run.addEventListener("click", async () => {
  run.disabled = true; output.textContent = ""; status.textContent = "Running…";
  let worker;
  let timer;
  const finish = message => {
    clearTimeout(timer); worker?.terminate(); status.textContent = message; run.disabled = false;
  };
  try {
    const response = await fetch("/config", { cache: "no-store" });
    if (!response.ok) throw new Error("HOST_CONFIGURATION_ERROR");
    const config = await response.json();
    worker = new Worker("/worker.mjs", { type: "module" });
    timer = setTimeout(() => finish("Execution failed: EXECUTION_TIMEOUT"), config.timeout);
    let outputSize = 0;
    worker.onmessage = ({ data }) => {
      if (data.type === "print") {
        outputSize += data.line.length;
        if (outputSize > 1024 * 1024) return finish("Execution failed: OUTPUT_LIMIT");
        output.textContent += data.line + "\n";
      } else if (data.type === "done") finish(data.exitCode === 0 ? "Completed — exit code 0" : `Failed — exit code ${data.exitCode}: ${data.error}`);
    };
    worker.onerror = () => finish("Execution failed: WORKER_ERROR");
    worker.postMessage(config);
  } catch (error) { finish(`Execution failed: ${error.message}`); }
});
