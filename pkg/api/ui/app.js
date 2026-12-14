const state = {
  token: "",
  mcpInitialized: false,
  mcpTools: [],
  pollTimer: null,
  recentWorkflows: [],
  lastSubmittedWorkflowId: "",
};

const els = {
  connBadge: document.getElementById("conn-badge"),
  pausedBadge: document.getElementById("paused-badge"),
  automergeBadge: document.getElementById("automerge-badge"),
  refreshFlagsBtn: document.getElementById("refresh-flags-btn"),
  authForm: document.getElementById("auth-form"),
  tokenInput: document.getElementById("bearer-token"),
  clearTokenBtn: document.getElementById("clear-token-btn"),

  tabs: Array.from(document.querySelectorAll('[role="tab"]')),
  panels: Array.from(document.querySelectorAll('[role="tabpanel"]')),

  inspectForm: document.getElementById("inspect-form"),
  inspectKind: document.getElementById("inspect-kind"),
  inspectWorkflowId: document.getElementById("inspect-workflow-id"),
  inspectAutopoll: document.getElementById("inspect-autopoll"),
  inspectAbortBtn: document.getElementById("inspect-abort-btn"),
  inspectStatus: document.getElementById("inspect-status"),
  inspectMetrics: document.getElementById("inspect-metrics"),
  inspectOutput: document.getElementById("inspect-output"),
  recentWrap: document.getElementById("recent-workflows-wrap"),
  recentList: document.getElementById("recent-workflows"),

  toggleRawSubmitBtn: document.getElementById("toggle-raw-submit-btn"),
  submitStructuredForm: document.getElementById("submit-structured-form"),
  submitRawForm: document.getElementById("submit-raw-form"),
  submitRawJson: document.getElementById("submit-raw-json"),
  submitResultBar: document.getElementById("submit-result-bar"),
  submitResultText: document.getElementById("submit-result-text"),
  jumpToInspectBtn: document.getElementById("jump-to-inspect-btn"),
  submitOutput: document.getElementById("submit-output"),

  abortTaskForm: document.getElementById("abort-task-form"),
  abortTaskWfId: document.getElementById("abort-task-wf-id"),
  abortTaskReason: document.getElementById("abort-task-reason"),
  abortTaskActor: document.getElementById("abort-task-actor"),
  abortTaskOutput: document.getElementById("abort-task-output"),

  abortChangeForm: document.getElementById("abort-change-form"),
  abortChangeRepo: document.getElementById("abort-change-repo"),
  abortChangeId: document.getElementById("abort-change-id"),
  abortChangeBranch: document.getElementById("abort-change-branch"),
  abortChangeRunId: document.getElementById("abort-change-run-id"),
  abortChangeReason: document.getElementById("abort-change-reason"),
  abortChangeActor: document.getElementById("abort-change-actor"),
  abortChangeOutput: document.getElementById("abort-change-output"),

  mcpLoadBtn: document.getElementById("mcp-load-btn"),
  mcpStatus: document.getElementById("mcp-status"),
  mcpToolSelect: document.getElementById("mcp-tool-select"),
  mcpToolDesc: document.getElementById("mcp-tool-desc"),
  mcpToolSchema: document.getElementById("mcp-tool-schema"),
  mcpCallForm: document.getElementById("mcp-call-form"),
  mcpToolArgs: document.getElementById("mcp-tool-args"),
  mcpOutput: document.getElementById("mcp-output"),

  confirmDialog: document.getElementById("confirm-dialog"),
  confirmDialogTitle: document.getElementById("confirm-dialog-title"),
  confirmDialogMessage: document.getElementById("confirm-dialog-message"),
};

// Accessible live announcer + ARIA :user-invalid sync.
const announcer = document.createElement("div");
announcer.setAttribute("aria-live", "polite");
announcer.classList.add("visually-hidden");
document.body.append(announcer);

let announceTimer;
let announcedField;
const flagged = new WeakSet();
const announced = new WeakSet();
const submitAttempted = new WeakSet();
const supportsUserInvalid = typeof CSS !== "undefined" && CSS.supports("selector(:user-invalid)");
const fallbackDirty = new WeakMap();

function spokenText(node) {
  const copy = node.cloneNode(true);
  copy.querySelectorAll('[aria-hidden="true"]').forEach((n) => n.remove());
  copy.querySelectorAll('[role="img"][aria-label]').forEach((n) => n.replaceWith(`${n.getAttribute("aria-label")}: `));
  return copy.textContent.replace(/\s+/g, " ").trim();
}

function linkError(el, shown) {
  const errorId = el.dataset.error;
  if (!errorId) return;
  const ids = (el.getAttribute("aria-describedby") || "")
    .split(/\s+/)
    .filter((id) => id && id !== errorId);
  if (shown) ids.push(errorId);
  if (ids.length) el.setAttribute("aria-describedby", ids.join(" "));
  else el.removeAttribute("aria-describedby");
}

function announceError(el) {
  const error = document.getElementById(el.dataset.error);
  if (!error) return;
  const label = el.labels?.[0] ? `${spokenText(el.labels[0])}: ` : "";
  clearTimeout(announceTimer);
  announcer.textContent = "";
  announcedField = el;
  announceTimer = setTimeout(() => {
    announcer.textContent = label + spokenText(error);
  }, 500);
}

function syncAria(el, announce = false) {
  if (!el.matches?.("input, select, textarea")) return;
  let invalid = false;
  if (supportsUserInvalid) {
    invalid = el.matches(":user-invalid") || (submitAttempted.has(el) && !el.validity.valid);
    el.classList.toggle("user-invalid-fallback", submitAttempted.has(el) && !el.validity.valid);
  } else {
    const st = fallbackDirty.get(el);
    invalid = Boolean(((st?.hasBlurred && st?.hasInteracted) || submitAttempted.has(el)) && !el.validity.valid);
    el.classList.toggle("user-invalid-fallback", invalid);
    el.classList.toggle("user-valid-fallback", Boolean(st?.hasBlurred && st?.hasInteracted && el.validity.valid));
  }
  if (invalid) {
    if (announce && !announced.has(el)) {
      announceError(el);
      announced.add(el);
    }
    el.setAttribute("aria-invalid", "true");
    linkError(el, true);
    flagged.add(el);
  } else if (flagged.has(el) || el.getAttribute("aria-invalid") !== "true") {
    el.setAttribute("aria-invalid", "false");
    linkError(el, false);
    flagged.delete(el);
    announced.delete(el);
    if (announcedField === el) {
      clearTimeout(announceTimer);
      announcer.textContent = "";
    }
  }
}

document.querySelectorAll("input, select, textarea").forEach((el) => syncAria(el));

document.addEventListener("blur", (e) => {
  if (!supportsUserInvalid && e.target.checkValidity) {
    const st = fallbackDirty.get(e.target) || { hasInteracted: false, hasBlurred: false };
    st.hasBlurred = true;
    fallbackDirty.set(e.target, st);
  }
  syncAria(e.target, true);
}, true);

document.addEventListener("input", (e) => {
  if (!supportsUserInvalid && e.target.checkValidity) {
    const st = fallbackDirty.get(e.target) || { hasInteracted: false, hasBlurred: false };
    st.hasInteracted = true;
    fallbackDirty.set(e.target, st);
  }
  if (e.target.hasAttribute("aria-invalid")) syncAria(e.target);
});

document.addEventListener("change", (e) => {
  if (!supportsUserInvalid && e.target.checkValidity) {
    const st = fallbackDirty.get(e.target) || { hasInteracted: false, hasBlurred: false };
    st.hasInteracted = true;
    fallbackDirty.set(e.target, st);
  }
  syncAria(e.target, true);
}, true);

document.addEventListener("invalid", (e) => {
  submitAttempted.add(e.target);
  if (!supportsUserInvalid) {
    fallbackDirty.set(e.target, { hasInteracted: true, hasBlurred: true });
  }
  announced.add(e.target);
  syncAria(e.target);
}, true);

function validateForm(form) {
  const controls = Array.from(form.querySelectorAll("input, select, textarea"));
  let firstInvalid = null;
  for (const control of controls) {
    if (!control.checkValidity()) {
      submitAttempted.add(control);
      syncAria(control);
      if (!firstInvalid) firstInvalid = control;
    }
  }
  if (firstInvalid) {
    firstInvalid.focus();
    return false;
  }
  return true;
}

function formatJSON(val) {
  return JSON.stringify(val, null, 2);
}

function requireToken() {
  if (state.token) return state.token;
  if (!supportsUserInvalid) {
    fallbackDirty.set(els.tokenInput, { hasInteracted: true, hasBlurred: true });
  }
  els.tokenInput.reportValidity();
  els.tokenInput.focus();
  throw new Error("Bearer token required");
}

async function callConnect(method, payload) {
  const token = requireToken();
  const resp = await fetch(`/converge.v1.ConvergeService/${method}`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "Connect-Protocol-Version": "1",
      Authorization: `Bearer ${token}`,
    },
    body: JSON.stringify(payload || {}),
  });
  const text = await resp.text();
  let data = {};
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = { raw: text };
    }
  }
  if (!resp.ok) {
    const msg = data.message || data.error || `HTTP ${resp.status}`;
    const code = data.code ? `${data.code}: ` : "";
    throw new Error(`${code}${msg}`);
  }
  return data;
}

let rpcSeq = 1;

async function callMCP(method, params, notify = false) {
  const token = requireToken();
  const body = notify
    ? { jsonrpc: "2.0", method, params }
    : { jsonrpc: "2.0", id: rpcSeq++, method, params };
  const resp = await fetch("/mcp", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${token}`,
    },
    body: JSON.stringify(body),
  });
  if (notify && resp.status === 202) {
    return null;
  }
  const text = await resp.text();
  let data = {};
  if (text) {
    data = JSON.parse(text);
  }
  if (!resp.ok) {
    throw new Error(data.error?.message || data.error || `HTTP ${resp.status}`);
  }
  if (data.error) {
    throw new Error(`RPC ${data.error.code}: ${data.error.message}`);
  }
  return data.result;
}

function setBadge(el, text, variant) {
  el.textContent = text;
  el.className = `badge badge-${variant}`;
}

async function refreshControlFlags() {
  if (!state.token) {
    setBadge(els.connBadge, "Disconnected", "neutral");
    setBadge(els.pausedBadge, "Paused: —", "neutral");
    setBadge(els.automergeBadge, "Auto-Merge Paused: —", "neutral");
    return;
  }
  try {
    const res = await callConnect("GetControlFlags", {});
    const flags = res.flags || {};
    const paused = Boolean(flags.paused);
    const autoMergePaused = Boolean(flags.autoMergePaused ?? flags.auto_merge_paused);
    setBadge(els.connBadge, "Connected", "ok");
    setBadge(els.pausedBadge, `Paused: ${paused ? "YES" : "no"}`, paused ? "danger" : "ok");
    setBadge(els.automergeBadge, `Auto-Merge Paused: ${autoMergePaused ? "YES" : "no"}`, autoMergePaused ? "warn" : "ok");
  } catch (err) {
    setBadge(els.connBadge, err.message, "danger");
  }
}

function stopPoll() {
  if (state.pollTimer !== null) {
    clearInterval(state.pollTimer);
    state.pollTimer = null;
  }
}

function activateTab(tabBtn) {
  const targetId = tabBtn.getAttribute("aria-controls");
  for (const btn of els.tabs) {
    const active = btn === tabBtn;
    btn.setAttribute("aria-selected", active ? "true" : "false");
    btn.tabIndex = active ? 0 : -1;
  }
  for (const panel of els.panels) {
    panel.hidden = panel.id !== targetId;
  }
  if (targetId !== "panel-inspect" && els.inspectAutopoll.checked) {
    els.inspectAutopoll.checked = false;
    stopPoll();
  }
}

els.tabs.forEach((btn, idx) => {
  btn.addEventListener("click", () => activateTab(btn));
  btn.addEventListener("keydown", (e) => {
    let next = -1;
    if (e.key === "ArrowRight") next = (idx + 1) % els.tabs.length;
    else if (e.key === "ArrowLeft") next = (idx - 1 + els.tabs.length) % els.tabs.length;
    else if (e.key === "Home") next = 0;
    else if (e.key === "End") next = els.tabs.length - 1;
    if (next >= 0) {
      e.preventDefault();
      els.tabs[next].focus();
      activateTab(els.tabs[next]);
    }
  });
});

function confirmAction(title, message) {
  return new Promise((resolve) => {
    els.confirmDialogTitle.textContent = title;
    els.confirmDialogMessage.textContent = message;
    els.confirmDialog.returnValue = "";
    const onClose = () => {
      const confirmed = els.confirmDialog.returnValue === "confirm";
      els.confirmDialog.returnValue = "";
      els.confirmDialog.removeEventListener("close", onClose);
      resolve(confirmed);
    };
    els.confirmDialog.addEventListener("close", onClose);
    els.confirmDialog.showModal();
  });
}

function rememberWorkflow(wfId, kind) {
  if (!wfId) return;
  state.recentWorkflows = [
    { wfId, kind },
    ...state.recentWorkflows.filter((item) => item.wfId !== wfId),
  ].slice(0, 6);
  els.recentWrap.hidden = state.recentWorkflows.length === 0;
  const nodes = state.recentWorkflows.map((item) => {
    const chip = document.createElement("button");
    chip.type = "button";
    chip.className = "chip";
    chip.textContent = `${item.wfId} (${item.kind})`;
    chip.addEventListener("click", () => {
      els.inspectKind.value = item.kind;
      els.inspectWorkflowId.value = item.wfId;
      void fetchInspection();
    });
    return chip;
  });
  els.recentList.replaceChildren(...nodes);
}

function renderInspectMetrics(kind, snapshot) {
  const entries = kind === "rollout"
    ? [
        ["Run ID", snapshot.runId],
        ["Total Repos", snapshot.totalRepos ?? 0],
        ["Completed", snapshot.completed ?? 0],
        ["Merged", snapshot.merged ?? 0],
        ["Escalated", snapshot.escalated ?? 0],
        ["Failed", snapshot.failed ?? 0],
        ["Cancelled", snapshot.cancelled ?? 0],
        ["Halted Reason", snapshot.haltedReason || "—"],
      ]
    : [
        ["Run ID", snapshot.runId],
        ["Repo", snapshot.repoPath],
        ["State", snapshot.state],
        ["Attempts", snapshot.attempts ?? 0],
        ["Change ID", snapshot.changeId || "—"],
        ["Head SHA", snapshot.headSha ? String(snapshot.headSha).slice(0, 12) : "—"],
      ];

  const cards = entries.map(([label, value]) => {
    const card = document.createElement("div");
    card.className = "metric-card";
    const kEl = document.createElement("span");
    kEl.className = "metric-label";
    kEl.textContent = String(label);
    const vEl = document.createElement("span");
    vEl.className = "metric-value";
    vEl.textContent = value !== undefined && value !== null && value !== "" ? String(value) : "—";
    card.append(kEl, vEl);
    return card;
  });
  els.inspectMetrics.hidden = false;
  els.inspectMetrics.replaceChildren(...cards);
}

async function fetchInspection() {
  if (!validateForm(els.inspectForm)) return;
  const kind = els.inspectKind.value;
  const wfId = els.inspectWorkflowId.value.trim();
  els.inspectStatus.textContent = `Fetching ${kind} status for ${wfId}…`;
  try {
    const method = kind === "rollout" ? "GetRolloutStatus" : "GetTaskStatus";
    const data = await callConnect(method, { workflowId: wfId });
    const snapshot = data.snapshot || {};
    renderInspectMetrics(kind, snapshot);
    els.inspectOutput.textContent = formatJSON(data);
    els.inspectStatus.textContent = `Last updated at ${new Date().toLocaleTimeString()}`;
    rememberWorkflow(wfId, kind);
  } catch (err) {
    els.inspectMetrics.hidden = true;
    els.inspectOutput.textContent = formatJSON({ error: err.message });
    els.inspectStatus.textContent = `Error: ${err.message}`;
  }
}

els.authForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  if (!validateForm(els.authForm)) return;
  state.token = els.tokenInput.value.trim();
  state.mcpInitialized = false;
  await refreshControlFlags();
});

els.clearTokenBtn.addEventListener("click", () => {
  state.token = "";
  state.mcpInitialized = false;
  state.mcpTools = [];
  els.tokenInput.value = "";
  stopPoll();
  els.inspectAutopoll.checked = false;
  void refreshControlFlags();
});

els.refreshFlagsBtn.addEventListener("click", () => {
  void refreshControlFlags();
});

els.inspectForm.addEventListener("submit", (e) => {
  e.preventDefault();
  void fetchInspection();
});

els.inspectAutopoll.addEventListener("change", () => {
  stopPoll();
  if (els.inspectAutopoll.checked) {
    void fetchInspection();
    state.pollTimer = setInterval(() => {
      void fetchInspection();
    }, 5000);
  }
});

els.inspectAbortBtn.addEventListener("click", async () => {
  const wfId = els.inspectWorkflowId.value.trim();
  if (!wfId) {
    validateForm(els.inspectForm);
    return;
  }
  const ok = await confirmAction("Abort active workflow?", `Signal cancellation for workflow "${wfId}"?`);
  if (!ok) return;
  try {
    const res = await callConnect("AbortTask", {
      workflowId: wfId,
      reason: "operator_abort_from_inspector",
      actor: "web-ui",
    });
    els.inspectOutput.textContent = formatJSON(res);
    els.inspectStatus.textContent = `Abort signal sent to ${wfId}`;
  } catch (err) {
    els.inspectStatus.textContent = `Abort failed: ${err.message}`;
  }
});

els.toggleRawSubmitBtn.addEventListener("click", () => {
  const showRaw = els.submitRawForm.hidden;
  els.submitRawForm.hidden = !showRaw;
  els.submitStructuredForm.hidden = showRaw;
  els.toggleRawSubmitBtn.textContent = showRaw ? "Structured Form Mode" : "Raw JSON Mode";
  els.toggleRawSubmitBtn.setAttribute("aria-pressed", showRaw ? "true" : "false");
});

function buildStructuredSubmitPayload() {
  const runId = document.getElementById("submit-run-id").value.trim();
  const repoPath = document.getElementById("submit-repo-path").value.trim();
  const tier = document.getElementById("submit-tier").value;
  const priority = document.getElementById("submit-priority").value;
  const team = document.getElementById("submit-team").value.trim();
  const driver = document.getElementById("submit-driver").value.trim();
  const budget = Number.parseInt(document.getElementById("submit-budget").value || "0", 10) || 0;
  const intentSummary = document.getElementById("submit-intent").value.trim();
  const command = document.getElementById("submit-command").value.trim();
  const allowAutoMerge = document.getElementById("submit-auto-merge").checked;
  const codemodOnly = document.getElementById("submit-codemod-only").checked;

  const task = {
    order: {
      runId,
      tier,
      priority,
      team,
      driver,
      intentSummary,
      budgetCentsUsd: budget,
      allowAutoMerge,
    },
    repoPath,
    effectiveTier: tier,
    codemodOnly,
    command,
  };

  const existingChangeId = document.getElementById("submit-existing-change-id").value.trim();
  const existingBranch = document.getElementById("submit-existing-branch").value.trim();
  const expectedHeadSha = document.getElementById("submit-expected-sha").value.trim();
  const sandboxPoolRef = document.getElementById("submit-pool-ref").value.trim();
  const fixInstructions = document.getElementById("submit-fix-instructions").value.trim();
  if (existingChangeId) task.existingChangeId = existingChangeId;
  if (existingBranch) task.existingBranch = existingBranch;
  if (expectedHeadSha) task.expectedHeadSha = expectedHeadSha;
  if (sandboxPoolRef) task.sandboxPoolRef = sandboxPoolRef;
  if (fixInstructions) task.fixInstructions = fixInstructions;

  return { task };
}

async function dispatchSubmit(payload) {
  try {
    const res = await callConnect("SubmitWorkOrder", payload);
    els.submitOutput.textContent = formatJSON(res);
    const wfId = res.workflowId || res.workflow_id || "";
    const runId = res.runId || res.run_id || "";
    if (wfId) {
      state.lastSubmittedWorkflowId = wfId;
      els.submitResultText.textContent = `Started ${wfId}${runId ? ` (run ${runId})` : ""}`;
      els.submitResultBar.hidden = false;
      rememberWorkflow(wfId, payload.fleet ? "rollout" : "task");
    }
  } catch (err) {
    els.submitResultBar.hidden = true;
    els.submitOutput.textContent = formatJSON({ error: err.message });
  }
}

els.submitStructuredForm.addEventListener("submit", (e) => {
  e.preventDefault();
  if (!validateForm(els.submitStructuredForm)) return;
  void dispatchSubmit(buildStructuredSubmitPayload());
});

els.submitRawForm.addEventListener("submit", (e) => {
  e.preventDefault();
  if (!validateForm(els.submitRawForm)) return;
  let parsed;
  try {
    parsed = JSON.parse(els.submitRawJson.value);
  } catch (err) {
    els.submitOutput.textContent = formatJSON({ error: `Invalid JSON: ${err.message}` });
    return;
  }
  void dispatchSubmit(parsed);
});

els.jumpToInspectBtn.addEventListener("click", () => {
  if (!state.lastSubmittedWorkflowId) return;
  els.inspectWorkflowId.value = state.lastSubmittedWorkflowId;
  activateTab(document.getElementById("tab-inspect"));
  void fetchInspection();
});

els.abortTaskForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  if (!validateForm(els.abortTaskForm)) return;
  const wfId = els.abortTaskWfId.value.trim();
  const ok = await confirmAction("Abort active workflow?", `Signal cancellation for "${wfId}"?`);
  if (!ok) return;
  try {
    const res = await callConnect("AbortTask", {
      workflowId: wfId,
      reason: els.abortTaskReason.value.trim() || "operator_abort",
      actor: els.abortTaskActor.value.trim() || "web-ui",
    });
    els.abortTaskOutput.textContent = formatJSON(res);
  } catch (err) {
    els.abortTaskOutput.textContent = formatJSON({ error: err.message });
  }
});

els.abortChangeForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  if (!validateForm(els.abortChangeForm)) return;
  const repoPath = els.abortChangeRepo.value.trim();
  const changeId = els.abortChangeId.value.trim();
  const branch = els.abortChangeBranch.value.trim();
  const ok = await confirmAction(
    "Abort and clean up change?",
    `Close change ${changeId} on "${repoPath}"${branch ? ` and delete branch "${branch}"` : ""}?`,
  );
  if (!ok) return;
  const runId = els.abortChangeRunId.value.trim();
  const spec = {
    repoPath,
    changeId,
    branch,
    reason: els.abortChangeReason.value.trim() || "superseded",
    actor: els.abortChangeActor.value.trim() || "web-ui",
  };
  if (runId) {
    spec.order = { runId };
  }
  try {
    const res = await callConnect("AbortChange", { spec });
    els.abortChangeOutput.textContent = formatJSON(res);
  } catch (err) {
    els.abortChangeOutput.textContent = formatJSON({ error: err.message });
  }
});

function renderSelectedMCPTool() {
  const name = els.mcpToolSelect.value;
  const tool = state.mcpTools.find((t) => t.name === name);
  if (!tool) {
    els.mcpToolDesc.value = "";
    els.mcpToolSchema.value = "{}";
    return;
  }
  els.mcpToolDesc.value = tool.description || "";
  els.mcpToolSchema.value = formatJSON(tool.inputSchema || {});
}

els.mcpLoadBtn.addEventListener("click", async () => {
  els.mcpStatus.textContent = "Initializing MCP session…";
  try {
    if (!state.mcpInitialized) {
      await callMCP("initialize", { protocolVersion: "2025-06-18" });
      await callMCP("notifications/initialized", {}, true);
      state.mcpInitialized = true;
    }
    const res = await callMCP("tools/list", {});
    state.mcpTools = Array.isArray(res?.tools) ? res.tools : [];
    const options = state.mcpTools.map((tool) => {
      const opt = document.createElement("option");
      opt.value = tool.name;
      opt.textContent = tool.name;
      return opt;
    });
    if (options.length === 0) {
      const emptyOpt = document.createElement("option");
      emptyOpt.value = "";
      emptyOpt.textContent = "No tools registered";
      options.push(emptyOpt);
    }
    els.mcpToolSelect.replaceChildren(...options);
    renderSelectedMCPTool();
    els.mcpStatus.textContent = `Loaded ${state.mcpTools.length} MCP tools.`;
  } catch (err) {
    els.mcpStatus.textContent = `MCP error: ${err.message}`;
  }
});

els.mcpToolSelect.addEventListener("change", renderSelectedMCPTool);

els.mcpCallForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  if (!validateForm(els.mcpCallForm)) return;
  const name = els.mcpToolSelect.value;
  if (!name) {
    els.mcpStatus.textContent = "Load and select an MCP tool first.";
    return;
  }
  let parsedArgs;
  try {
    parsedArgs = JSON.parse(els.mcpToolArgs.value || "{}");
  } catch (err) {
    els.mcpOutput.textContent = formatJSON({ error: `Invalid JSON arguments: ${err.message}` });
    return;
  }
  if (name.includes("Abort")) {
    const ok = await confirmAction("Invoke abort MCP tool?", `Execute "${name}" against Converge?`);
    if (!ok) return;
  }
  els.mcpStatus.textContent = `Calling ${name}…`;
  try {
    const res = await callMCP("tools/call", { name, arguments: parsedArgs });
    els.mcpOutput.textContent = formatJSON(res);
    els.mcpStatus.textContent = `Completed ${name} at ${new Date().toLocaleTimeString()}`;
  } catch (err) {
    els.mcpOutput.textContent = formatJSON({ error: err.message });
    els.mcpStatus.textContent = `Call failed: ${err.message}`;
  }
});
