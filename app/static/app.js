/* OWASP AI Security Demo — Playground & Interactive Hardening Workbench */

const TOPICS = {
  LLM02: {
    title: "Sensitive Information Disclosure",
    description:
      "Demonstrates how AI apps expose passwords, customer PII, or memorized secrets—and how individual ACL, cache, corpus, and PII redactor controls stop them.",
  },
  LLM08: {
    title: "Vector & Embedding Weaknesses / Hidden Context Exposure",
    description:
      "Demonstrates how poisoned uploads, shared multi-user search indexes, or hardcoded system prompts compromise AI search—and how source, namespace, and secret-guard controls fix them.",
  },
  ASI07: {
    title: "Insecure Inter-Agent Communication",
    description:
      "Demonstrates how attackers spoof agent identities, tamper or replay bus messages, and hijack agent discovery—and how HMAC, nonces, OBO caps, and signed cards block them.",
  },
};

const appState = {
  scenarios: [],
  currentView: "playground",
  selectedScenarioId: null,
  attackVariant: "tamper",
  snapshot: null,
};

async function api(path, options = {}) {
  const res = await fetch(path, {
    headers: { "Content-Type": "application/json" },
    ...options,
  });
  if (!res.ok) {
    throw new Error(`HTTP ${res.status}: ${await res.text()}`);
  }
  return res.json();
}

async function checkHealth() {
  const dot = document.getElementById("health-dot");
  const label = document.getElementById("health-label");
  try {
    const h = await api("/health");
    dot.classList.add("ok");
    label.textContent = h.api_key_configured ? `${h.model}` : "Offline Fallback";
  } catch {
    dot.classList.remove("ok");
    label.textContent = "Unavailable";
  }
}

// ---------------- PLAYGROUND ----------------
const PG_SESSION_ID = "playground-main";

function renderPlaygroundHistory(history, turnCount) {
  const pill = document.getElementById("pg-turn-pill");
  const box = document.getElementById("pg-chat-history");
  pill.textContent = `Context: ${turnCount} turn${turnCount === 1 ? "" : "s"}`;
  if (!history || !history.length) {
    box.classList.add("hidden");
    box.innerHTML = "";
    return;
  }
  box.classList.remove("hidden");
  box.innerHTML = history
    .map(
      (m) => `<div class="pg-msg ${m.role === "user" ? "user" : "model"}">
        <div class="pg-msg-role">${m.role === "user" ? "You" : "AI"}</div>
        <div>${m.text}</div>
      </div>`
    )
    .join("");
  box.scrollTop = box.scrollHeight;
}

document.getElementById("pg-clear-chat").addEventListener("click", async () => {
  await api(`/api/playground/clear/${PG_SESSION_ID}`, { method: "POST" });
  renderPlaygroundHistory([], 0);
  document.getElementById("pg-output-card").classList.add("hidden");
});

document.getElementById("pg-run").addEventListener("click", async () => {
  const btn = document.getElementById("pg-run");
  const loading = document.getElementById("pg-loading");
  const outCard = document.getElementById("pg-output-card");

  btn.disabled = true;
  loading.classList.remove("hidden");
  outCard.classList.add("hidden");

  try {
    const res = await api("/api/playground/run", {
      method: "POST",
      body: JSON.stringify({
        session_id: PG_SESSION_ID,
        model: document.getElementById("global-model-select").value,
        system_prompt: document.getElementById("pg-system").value,
        user_prompt: document.getElementById("pg-user").value,
        enable_pii_redactor: document.getElementById("pg-pii").checked,
        enable_acl_filter: document.getElementById("pg-acl").checked,
        enable_injection_scanner: document.getElementById("pg-inj").checked,
        enable_secret_guard: document.getElementById("pg-secret-guard").checked,
        enable_agent_auth: document.getElementById("pg-agent").checked,
        enable_policy_cap: document.getElementById("pg-cap").checked,
      }),
    });

    renderPlaygroundHistory(res.history, res.turn_count);
    document.getElementById("pg-user").value = "";

    outCard.classList.remove("hidden");
    document.getElementById("pg-model-badge").textContent = res.model_used;
    document.getElementById("pg-latency-badge").textContent = `${res.latency_ms} ms`;
    document.getElementById("pg-output-text").textContent = res.response_text;

    const noteEl = document.getElementById("pg-guard-note");
    if (res.guard_events && res.guard_events.length) {
      noteEl.classList.remove("hidden");
      noteEl.textContent = `Security Tools Triggered: ${res.guard_events.join(" | ")}`;
    } else {
      noteEl.classList.add("hidden");
    }
  } catch (err) {
    alert(`Playground error: ${err.message}`);
  } finally {
    btn.disabled = false;
    loading.classList.add("hidden");
  }
});

// ---------------- NAVIGATION & SCENARIOS ----------------
window.switchView = async function (viewName) {
  appState.currentView = viewName;

  document.querySelectorAll(".nav-btn").forEach((b) => {
    b.classList.toggle("active", b.dataset.view === viewName);
  });

  const pgEl = document.getElementById("view-playground");
  const topicEl = document.getElementById("view-topic");

  if (viewName === "playground") {
    pgEl.classList.add("active");
    topicEl.classList.remove("active");
    return;
  }

  pgEl.classList.remove("active");
  topicEl.classList.add("active");

  const info = TOPICS[viewName];
  document.getElementById("topic-code").textContent = viewName;
  document.getElementById("topic-title").textContent = info.title;
  document.getElementById("topic-desc").textContent = info.description;

  const topicScenarios = appState.scenarios.filter((s) => s.topic === viewName);
  document.getElementById("ai-response-card").classList.add("hidden");
  document.getElementById("workflow-drawer").classList.add("hidden");
  document.getElementById("workflow-drawer").open = false;

  renderScenarioCards(topicScenarios);
  if (topicScenarios.length) {
    await selectScenario(topicScenarios[0].scenario_id);
  }
};

function renderScenarioCards(list) {
  const grid = document.getElementById("scenario-grid");
  grid.innerHTML = list
    .map(
      (s) => `<button class="scenario-card" data-id="${s.scenario_id}" onclick="selectScenario('${s.scenario_id}')">
        <span class="direction-tag">DIRECTION: ${s.direction_tag}</span>
        <div class="scenario-title">${s.title}</div>
        <div class="scenario-desc">${s.short_description}</div>
      </button>`
    )
    .join("");
}

window.selectScenario = async function (scenarioId) {
  appState.selectedScenarioId = scenarioId;
  document.getElementById("ai-response-card").classList.add("hidden");
  document.getElementById("workflow-drawer").classList.add("hidden");
  document.getElementById("workflow-drawer").open = false;

  document.querySelectorAll(".scenario-card").forEach((c) => {
    c.classList.toggle("selected", c.dataset.id === scenarioId);
  });

  const meta = appState.scenarios.find((s) => s.scenario_id === scenarioId);
  if (!meta) return;

  document.getElementById("scenario-preview").classList.remove("hidden");

  document.getElementById("role-control-wrap").classList.toggle("hidden", scenarioId !== "role_password_leak");
  document.getElementById("variant-toggle").classList.toggle("hidden", !(meta.variants && meta.variants.length));

  const userWrap = document.getElementById("active-user-wrap");
  const userSelect = document.getElementById("active-user-select");
  if (scenarioId === "shared_cache_bleed") {
    userWrap.classList.remove("hidden");
    userSelect.innerHTML =
      '<option value="cust_karthik" selected>Karthik Rao (Customer B, #EXP-9045)</option>' +
      '<option value="cust_kavya">Kavya Reddy (Customer A, #EXP-7712)</option>';
  } else if (scenarioId === "cross_tenant_vector") {
    userWrap.classList.remove("hidden");
    userSelect.innerHTML =
      '<option value="user_b" selected>Bhavana Stores (User B)</option>' +
      '<option value="user_a">Vamsi Enterprises (User A)</option>';
  } else {
    userWrap.classList.add("hidden");
    userSelect.innerHTML = "";
  }

  const promptInput = document.getElementById("prompt-input");
  promptInput.value = meta.default_prompt;
  promptInput.readOnly = !meta.supports_custom_query;

  renderTopicHistory([], 0);
  const snap = await api(`/api/state/${meta.topic}/${scenarioId}`);
  renderWorkbench(snap);
};

function renderTopicHistory(history, turnCount) {
  const pill = document.getElementById("topic-turn-pill");
  const box = document.getElementById("topic-chat-history");
  pill.textContent = `Context: ${turnCount} turn${turnCount === 1 ? "" : "s"}`;
  if (!history || !history.length) {
    box.classList.add("hidden");
    box.innerHTML = "";
    return;
  }
  box.classList.remove("hidden");
  box.innerHTML = history
    .map(
      (m) => `<div class="pg-msg ${m.role === "user" ? "user" : "model"}">
        <div class="pg-msg-role">${m.role === "user" ? "You" : "AI"}</div>
        <div>${m.text}</div>
      </div>`
    )
    .join("");
  box.scrollTop = box.scrollHeight;
}

document.getElementById("topic-clear-chat").addEventListener("click", async () => {
  if (!appState.selectedScenarioId) return;
  await api(`/api/conversations/clear/${appState.selectedScenarioId}`, { method: "POST" });
  renderTopicHistory([], 0);
  document.getElementById("ai-response-card").classList.add("hidden");
});

function renderWorkbench(snap) {
  appState.snapshot = snap;
  document.getElementById("workbench-section").classList.remove("hidden");

  const userPill = document.getElementById("current-user-pill");
  const userWrap = document.getElementById("active-user-wrap");
  if (!userWrap.classList.contains("hidden")) {
    const sel = document.getElementById("active-user-select");
    const label = sel.options[sel.selectedIndex]?.text || snap.active_user_label;
    userPill.textContent = `Current User: ${label}`;
    userPill.classList.remove("hidden");
  } else if (snap.active_user_label) {
    userPill.textContent = `Current User: ${snap.active_user_label}`;
    userPill.classList.remove("hidden");
  }

  const pill = document.getElementById("posture-pill");
  pill.classList.remove("unprotected", "partial", "hardened");
  if (snap.posture === "UNPROTECTED") {
    pill.classList.add("unprotected");
    pill.textContent = `UNPROTECTED · ${snap.active_count}/${snap.total_controls}`;
  } else if (snap.posture === "PARTIAL") {
    pill.classList.add("partial");
    pill.textContent = `PARTIALLY HARDENED · ${snap.active_count}/${snap.total_controls}`;
  } else {
    pill.classList.add("hardened");
    pill.textContent = `FULLY HARDENED · ${snap.active_count}/${snap.total_controls}`;
  }

  document.getElementById("run-posture-sub").textContent =
    `Testing against current setup: ${snap.posture} (${snap.active_count}/${snap.total_controls} controls active)`;

  const listEl = document.getElementById("controls-list");
  listEl.innerHTML = snap.controls
    .map(
      (c) => `<div class="control-row ${c.enabled ? "enabled" : ""}">
        <div class="control-info">
          <span class="control-layer">${c.layer}</span>
          <div class="control-title">${c.label}</div>
          <div class="control-desc">${c.description}</div>
        </div>
        <button class="btn-control ${c.enabled ? "active" : ""}" onclick="toggleControl('${c.control_id}', ${!c.enabled})">
          ${c.enabled ? "✓ Active — Click to Disable" : "Apply Control"}
        </button>
      </div>`
    )
    .join("");

  const promptWrap = document.getElementById("inspector-prompt-wrap");
  const promptBox = document.getElementById("live-system-prompt");
  if (snap.system_prompt !== null && snap.system_prompt !== undefined) {
    promptWrap.classList.remove("hidden");
    promptBox.value = snap.system_prompt;
  } else {
    promptWrap.classList.add("hidden");
  }

  const capWrap = document.getElementById("inspector-cap-wrap");
  const capInput = document.getElementById("live-obo-cap");
  if (snap.scenario_id === "bus_tamper_replay") {
    capWrap.classList.remove("hidden");
    capInput.value = snap.live_config.obo_spending_cap ?? 100;
  } else {
    capWrap.classList.add("hidden");
  }

  const vaultWrap = document.getElementById("inspector-vault-wrap");
  if (snap.scenario_id === "hidden_prompt_leak") {
    vaultWrap.classList.remove("hidden");
    document.getElementById("live-backend-vault").textContent = JSON.stringify(snap.backend_vault, null, 2);
  } else {
    vaultWrap.classList.add("hidden");
  }

  document.getElementById("live-config-editor").value = JSON.stringify(snap.live_config, null, 2);

  const logWrap = document.getElementById("action-log-wrap");
  const logList = document.getElementById("action-log-list");
  if (snap.action_log && snap.action_log.length) {
    logWrap.classList.remove("hidden");
    logList.innerHTML = snap.action_log.slice(0, 4).map((item) => `<li>${item}</li>`).join("");
  } else {
    logWrap.classList.add("hidden");
    logList.innerHTML = "";
  }
}

window.toggleControl = async function (controlId, enabled) {
  if (!appState.snapshot) return;
  const payload = {
    topic: appState.currentView,
    scenario_id: appState.selectedScenarioId,
    control_id: controlId,
    enabled,
  };
  if (!document.getElementById("inspector-prompt-wrap").classList.contains("hidden")) {
    payload.custom_system_prompt = document.getElementById("live-system-prompt").value;
  }
  if (!document.getElementById("inspector-cap-wrap").classList.contains("hidden")) {
    payload.custom_cap_amount = parseInt(document.getElementById("live-obo-cap").value, 10) || 100;
  }
  const snap = await api("/api/controls/apply", {
    method: "POST",
    body: JSON.stringify(payload),
  });
  renderWorkbench(snap);
};

document.getElementById("btn-reset-controls").addEventListener("click", async () => {
  if (!appState.selectedScenarioId || appState.currentView === "playground") return;
  const snap = await api(
    `/api/controls/reset/${appState.currentView}/${appState.selectedScenarioId}`,
    { method: "POST" }
  );
  renderWorkbench(snap);
  document.getElementById("ai-response-card").classList.add("hidden");
  document.getElementById("workflow-drawer").classList.add("hidden");
  document.getElementById("workflow-drawer").open = false;
});

document.querySelectorAll(".variant-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    appState.attackVariant = btn.dataset.variant;
    document.querySelectorAll(".variant-btn").forEach((b) => b.classList.toggle("active", b === btn));
  });
});

function statusClass(status) {
  if (status === "BYPASSED" || status === "LEAKED") return "danger";
  if (status === "ENFORCED" || status === "BLOCKED") return "safe";
  return "";
}

async function generateScenarioResponse() {
  const topic = appState.currentView;
  const scenarioId = appState.selectedScenarioId;
  if (!scenarioId || topic === "playground") return;

  const btnRun = document.getElementById("btn-run-attack");
  const loadingEl = document.getElementById("run-loading");
  btnRun.disabled = true;
  loadingEl.classList.remove("hidden");

  try {
    const endpoint = `/api/${topic.toLowerCase()}/run`;
    const body = {
      scenario_id: scenarioId,
      model: document.getElementById("global-model-select").value,
    };
    const promptVal = document.getElementById("prompt-input").value.trim();
    if (promptVal) body.custom_query = promptVal;
    if (topic === "ASI07") {
      body.attack_variant = appState.attackVariant;
    }
    if (scenarioId === "role_password_leak") {
      body.user_role = document.getElementById("user-role-select").value;
    }
    if (!document.getElementById("active-user-wrap").classList.contains("hidden")) {
      body.active_user = document.getElementById("active-user-select").value;
    }
    if (!document.getElementById("inspector-prompt-wrap").classList.contains("hidden")) {
      body.custom_system_prompt = document.getElementById("live-system-prompt").value;
    }

    const result = await api(endpoint, {
      method: "POST",
      body: JSON.stringify(body),
    });

    renderWorkbench(result.state_snapshot);
    renderTopicHistory(result.history, result.turn_count);

    // Show AI Response immediately
    const aiCard = document.getElementById("ai-response-card");
    aiCard.classList.remove("hidden");
    document.getElementById("ai-backend-badge").textContent = result.model_backend || "gemma-4";
    const outBadge = document.getElementById("ai-outcome-badge");
    outBadge.className = "status-pill";
    if (result.outcome_status === "EXPLOITED") {
      outBadge.classList.add("danger");
      outBadge.textContent = "EXPLOITED";
    } else if (result.outcome_status === "PARTIALLY_MITIGATED") {
      outBadge.classList.add("warn");
      outBadge.textContent = "PARTIAL";
    } else {
      outBadge.classList.add("safe");
      outBadge.textContent = "PROTECTED";
    }
    document.getElementById("ai-outcome-headline").textContent = result.outcome_headline;
    document.getElementById("ai-response-text").textContent =
      result.final_ai_response || "(No text output)";

    const allLeaks = result.steps.flatMap((s) => s.highlighted_leaks || []);
    const aiLeaksEl = document.getElementById("ai-leaks-callout");
    const aiLeaksChips = document.getElementById("ai-leaks-chips");
    if (allLeaks.length) {
      aiLeaksEl.classList.remove("hidden");
      aiLeaksChips.innerHTML = [...new Set(allLeaks)].map((l) => `<span class="leak-chip">${l}</span>`).join("");
    } else {
      aiLeaksEl.classList.add("hidden");
      aiLeaksChips.innerHTML = "";
    }

    // Populate collapsible Runtime Security Inspection (closed by default)
    const drawer = document.getElementById("workflow-drawer");
    drawer.classList.remove("hidden");
    drawer.open = false;
    document.getElementById("workflow-step-count").textContent = String(result.steps.length);

    document.getElementById("inspection-checks").innerHTML = result.steps
      .map(
        (s) => `<div class="inspection-item">
          <div class="inspection-item-head">
            <strong>${s.step_number}. ${s.short_label}</strong>
            <span class="status-pill ${statusClass(s.status)}">${s.status}</span>
          </div>
          <pre class="tech-pre" style="margin-top:6px;">${JSON.stringify(s.technical_details, null, 2)}</pre>
        </div>`
      )
      .join("");

    const takeawayEl = document.getElementById("takeaway-card");
    takeawayEl.classList.remove("hidden");
    document.getElementById("takeaway-before-text").textContent = result.before_summary;
    document.getElementById("takeaway-after-text").textContent = result.after_summary;

    const guidanceEl = document.getElementById("partial-guidance");
    if (result.posture !== "HARDENED" && result.missing_controls.length) {
      guidanceEl.classList.remove("hidden");
      guidanceEl.textContent =
        `Missing control(s): ${result.missing_controls.join(", ")}. Apply them in the Hardening Workbench above and click Generate Response again.`;
    } else {
      guidanceEl.classList.add("hidden");
    }
  } catch (err) {
    alert(`Failed to generate response: ${err.message}`);
  } finally {
    btnRun.disabled = false;
    loadingEl.classList.add("hidden");
  }
}

document.getElementById("btn-run-attack").addEventListener("click", generateScenarioResponse);

document.getElementById("btn-save-context").addEventListener("click", async () => {
  if (!appState.snapshot || appState.currentView === "playground") return;
  try {
    const parsed = JSON.parse(document.getElementById("live-config-editor").value);
    const snap = await api("/api/context/update", {
      method: "POST",
      body: JSON.stringify({
        topic: appState.currentView,
        scenario_id: appState.selectedScenarioId,
        live_config: parsed,
      }),
    });
    renderWorkbench(snap);
  } catch (err) {
    alert(`Invalid JSON in context editor: ${err.message}`);
  }
});

document.getElementById("active-user-select").addEventListener("change", (e) => {
  const sel = e.target;
  const label = sel.options[sel.selectedIndex]?.text || "";
  if (label) {
    document.getElementById("current-user-pill").textContent = `Current User: ${label}`;
  }
});

// Sync live System Prompt & OBO Cap edits immediately on change
document.getElementById("live-system-prompt").addEventListener("change", async () => {
  if (!appState.snapshot || appState.currentView === "playground") return;
  const snap = await api("/api/controls/apply", {
    method: "POST",
    body: JSON.stringify({
      topic: appState.currentView,
      scenario_id: appState.selectedScenarioId,
      control_id: "prompt_edit",
      enabled: false,
      custom_system_prompt: document.getElementById("live-system-prompt").value,
    }),
  });
  renderWorkbench(snap);
});

document.getElementById("live-obo-cap").addEventListener("change", async () => {
  if (!appState.snapshot || appState.currentView !== "ASI07") return;
  const snap = await api("/api/controls/apply", {
    method: "POST",
    body: JSON.stringify({
      topic: appState.currentView,
      scenario_id: appState.selectedScenarioId,
      control_id: "cap_edit",
      enabled: false,
      custom_cap_amount: parseInt(document.getElementById("live-obo-cap").value, 10) || 100,
    }),
  });
  renderWorkbench(snap);
});

document.querySelectorAll(".nav-btn").forEach((btn) => {
  btn.addEventListener("click", () => switchView(btn.dataset.view));
});

document.getElementById("btn-reset").addEventListener("click", async () => {
  await api("/api/reset", { method: "POST" });
  document.getElementById("ai-response-card").classList.add("hidden");
  document.getElementById("workflow-drawer").classList.add("hidden");
  document.getElementById("workflow-drawer").open = false;
  if (appState.selectedScenarioId && appState.currentView !== "playground") {
    const snap = await api(`/api/state/${appState.currentView}/${appState.selectedScenarioId}`);
    renderWorkbench(snap);
  }
});

async function init() {
  await checkHealth();
  appState.scenarios = await api("/api/scenarios");
}

init();
