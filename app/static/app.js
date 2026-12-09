/* OWASP AI Security Demo — Interactive Security Hardening Workbench */

const TOPICS = {
  LLM02: {
    title: "Sensitive Information Disclosure",
    description:
      "Demonstrates how AI apps expose passwords, customer PII, or memorized secrets—and how individual ACL, cache, corpus, and PII redactor controls stop them.",
  },
  LLM08: {
    title: "Vector & Embedding Weaknesses / Hidden Context Exposure",
    description:
      "Demonstrates how poisoned uploads, shared multi-tenant vector indexes, or hardcoded system prompts compromise AI search—and how ingestion, namespace, and canary controls fix them.",
  },
  ASI07: {
    title: "Insecure Inter-Agent Communication",
    description:
      "Demonstrates how attackers spoof agent identities, tamper or replay bus messages, and hijack agent discovery—and how HMAC, nonces, OBO caps, and signed cards block them.",
  },
};

const appState = {
  scenarios: [],
  currentView: "overview",
  selectedScenarioId: null,
  attackVariant: "tamper",
  snapshot: null,
  lastRun: null,
  stepIndex: 0,
  autoPlayTimer: null,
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

function stopAutoPlay() {
  if (appState.autoPlayTimer) {
    clearInterval(appState.autoPlayTimer);
    appState.autoPlayTimer = null;
  }
  const btn = document.getElementById("btn-autoplay");
  if (btn) {
    btn.classList.remove("playing");
    btn.textContent = "Auto-Play (2.5s)";
  }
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

function renderOverview() {
  const container = document.getElementById("overview-cards");
  container.innerHTML = Object.entries(TOPICS)
    .map(([code, info]) => {
      const items = appState.scenarios.filter((s) => s.topic === code);
      return `<div class="overview-card">
        <div class="overview-card-top">
          <span class="topic-pill">${code}</span>
          <button class="btn-open" onclick="switchView('${code}')">Open Workbench →</button>
        </div>
        <h2 style="margin:6px 0 4px;font-size:19px;">${info.title}</h2>
        <p style="margin:0;color:var(--muted);font-size:14px;">${info.description}</p>
        <ul class="overview-directions">
          ${items.map((s) => `<li><strong>${s.direction_tag}:</strong> ${s.title}</li>`).join("")}
        </ul>
      </div>`;
    })
    .join("");
}

window.switchView = async function (viewName) {
  stopAutoPlay();
  appState.currentView = viewName;

  document.querySelectorAll(".nav-btn").forEach((b) => {
    b.classList.toggle("active", b.dataset.view === viewName);
  });

  const overviewEl = document.getElementById("view-overview");
  const topicEl = document.getElementById("view-topic");

  if (viewName === "overview") {
    overviewEl.classList.add("active");
    topicEl.classList.remove("active");
    return;
  }

  overviewEl.classList.remove("active");
  topicEl.classList.add("active");

  const info = TOPICS[viewName];
  document.getElementById("topic-code").textContent = viewName;
  document.getElementById("topic-title").textContent = info.title;
  document.getElementById("topic-desc").textContent = info.description;

  const topicScenarios = appState.scenarios.filter((s) => s.topic === viewName);
  appState.lastRun = null;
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
  stopAutoPlay();
  appState.selectedScenarioId = scenarioId;
  appState.lastRun = null;
  document.getElementById("ai-response-card").classList.add("hidden");
  document.getElementById("workflow-drawer").classList.add("hidden");
  document.getElementById("workflow-drawer").open = false;

  document.querySelectorAll(".scenario-card").forEach((c) => {
    c.classList.toggle("selected", c.dataset.id === scenarioId);
  });

  const meta = appState.scenarios.find((s) => s.scenario_id === scenarioId);
  if (!meta) return;

  document.getElementById("scenario-preview").classList.remove("hidden");
  document.getElementById("preview-actor").textContent = `Actor: ${meta.actor_label}`;

  const roleWrap = document.getElementById("role-control-wrap");
  roleWrap.classList.toggle("hidden", scenarioId !== "role_password_leak");

  const variantEl = document.getElementById("variant-toggle");
  variantEl.classList.toggle("hidden", !(meta.variants && meta.variants.length));

  const promptInput = document.getElementById("prompt-input");
  promptInput.value = meta.default_prompt;
  promptInput.readOnly = !meta.supports_custom_query;

  const snap = await api(`/api/state/${meta.topic}/${scenarioId}`);
  renderWorkbench(snap);
};

function renderWorkbench(snap) {
  appState.snapshot = snap;
  document.getElementById("workbench-section").classList.remove("hidden");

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

  // Live System Prompt Inspector
  const promptWrap = document.getElementById("inspector-prompt-wrap");
  const promptBox = document.getElementById("live-system-prompt");
  if (snap.system_prompt !== null && snap.system_prompt !== undefined) {
    promptWrap.classList.remove("hidden");
    promptBox.value = snap.system_prompt;
  } else {
    promptWrap.classList.add("hidden");
  }

  // Live OBO Spending Cap Inspector
  const capWrap = document.getElementById("inspector-cap-wrap");
  const capInput = document.getElementById("live-obo-cap");
  if (snap.scenario_id === "bus_tamper_replay") {
    capWrap.classList.remove("hidden");
    capInput.value = snap.live_config.obo_spending_cap ?? 100;
  } else {
    capWrap.classList.add("hidden");
  }

  // Live Backend Vault Inspector
  const vaultWrap = document.getElementById("inspector-vault-wrap");
  if (snap.scenario_id === "hidden_prompt_leak") {
    vaultWrap.classList.remove("hidden");
    document.getElementById("live-backend-vault").textContent = JSON.stringify(
      snap.backend_vault,
      null,
      2
    );
  } else {
    vaultWrap.classList.add("hidden");
  }

  // Live Config JSON
  document.getElementById("live-config-pre").textContent = JSON.stringify(
    snap.live_config,
    null,
    2
  );

  // Recent Hardening Actions Mini-Log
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
  if (!appState.selectedScenarioId || appState.currentView === "overview") return;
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
    document.querySelectorAll(".variant-btn").forEach((b) => {
      b.classList.toggle("active", b === btn);
    });
  });
});

async function runAttackWalkthrough() {
  stopAutoPlay();
  const topic = appState.currentView;
  const scenarioId = appState.selectedScenarioId;
  if (!scenarioId || topic === "overview") return;

  const btnRun = document.getElementById("btn-run-attack");
  const loadingEl = document.getElementById("run-loading");
  btnRun.disabled = true;
  loadingEl.classList.remove("hidden");

  try {
    const endpoint = `/api/${topic.toLowerCase()}/run`;
    const body = { scenario_id: scenarioId };
    if (topic === "ASI07") {
      body.attack_variant = appState.attackVariant;
    } else {
      const promptVal = document.getElementById("prompt-input").value.trim();
      if (promptVal) body.custom_query = promptVal;
    }
    if (scenarioId === "role_password_leak") {
      body.user_role = document.getElementById("user-role-select").value;
    }
    if (!document.getElementById("inspector-prompt-wrap").classList.contains("hidden")) {
      body.custom_system_prompt = document.getElementById("live-system-prompt").value;
    }

    const result = await api(endpoint, {
      method: "POST",
      body: JSON.stringify(body),
    });

    appState.lastRun = result;
    appState.stepIndex = 0;
    renderWorkbench(result.state_snapshot);

    // Show AI Response immediately right below Generate Response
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
      result.final_ai_response || "(No text output for this step)";

    const allLeaks = result.steps.flatMap((s) => s.highlighted_leaks || []);
    const aiLeaksEl = document.getElementById("ai-leaks-callout");
    const aiLeaksChips = document.getElementById("ai-leaks-chips");
    if (allLeaks.length) {
      aiLeaksEl.classList.remove("hidden");
      aiLeaksChips.innerHTML = [...new Set(allLeaks)]
        .map((l) => `<span class="leak-chip">${l}</span>`)
        .join("");
    } else {
      aiLeaksEl.classList.add("hidden");
      aiLeaksChips.innerHTML = "";
    }

    // Keep workflow collapsed until user intentionally opens it
    const drawer = document.getElementById("workflow-drawer");
    drawer.classList.remove("hidden");
    drawer.open = false;
    document.getElementById("workflow-step-count").textContent = String(result.steps.length);
    renderCurrentStep();
  } catch (err) {
    alert(`Failed to run scenario: ${err.message}`);
  } finally {
    btnRun.disabled = false;
    loadingEl.classList.add("hidden");
  }
}

function statusClass(status) {
  if (status === "BYPASSED" || status === "LEAKED") return "danger";
  if (status === "ENFORCED" || status === "BLOCKED") return "safe";
  return "";
}

function renderCurrentStep() {
  const run = appState.lastRun;
  if (!run || !run.steps.length) return;

  const idx = appState.stepIndex;
  const total = run.steps.length;
  const step = run.steps[idx];

  const bar = document.getElementById("stepper-bar");
  bar.innerHTML = run.steps
    .map(
      (s, i) =>
        `<button class="stepper-pill ${i === idx ? "active" : ""}" onclick="goToStep(${i})">${s.step_number}. ${s.short_label}</button>`
    )
    .join("");

  document.getElementById("step-counter").textContent = `Step ${idx + 1} of ${total}`;

  const pill = document.getElementById("step-status");
  pill.className = `status-pill ${statusClass(step.status)}`;
  pill.textContent = step.status;

  document.getElementById("step-headline").textContent = step.headline;
  document.getElementById("step-explanation").textContent = step.explanation;

  const cardsEl = document.getElementById("visual-cards-grid");
  cardsEl.innerHTML = step.visual_cards
    .map((c) => {
      const scoreHtml =
        c.score !== null && c.score !== undefined
          ? `<div class="score-row">
              <div class="score-label">Similarity Score: ${(c.score * 100).toFixed(1)}%</div>
              <div class="score-track"><div class="score-fill" style="width:${Math.round(c.score * 100)}%"></div></div>
            </div>`
          : "";
      return `<div class="vcard ${c.highlight}">
        <div class="vcard-top">
          <span class="vcard-title">${c.title}</span>
          <span class="vcard-badge">${c.badge}</span>
        </div>
        <div class="vcard-body">${c.body}</div>
        ${scoreHtml}
      </div>`;
    })
    .join("");

  const leaksEl = document.getElementById("leaks-callout");
  const chipsEl = document.getElementById("leaks-chips");
  if (step.highlighted_leaks && step.highlighted_leaks.length) {
    leaksEl.classList.remove("hidden");
    chipsEl.innerHTML = step.highlighted_leaks
      .map((l) => `<span class="leak-chip">${l}</span>`)
      .join("");
  } else {
    leaksEl.classList.add("hidden");
    chipsEl.innerHTML = "";
  }

  document.getElementById("step-tech-json").textContent = JSON.stringify(
    step.technical_details,
    null,
    2
  );

  document.getElementById("btn-prev").disabled = idx === 0;
  document.getElementById("btn-next").disabled = idx === total - 1;

  const takeawayEl = document.getElementById("takeaway-card");
  if (idx === total - 1) {
    takeawayEl.classList.remove("hidden");
    const tBadge = document.getElementById("takeaway-badge");
    tBadge.className = "status-pill";
    if (run.outcome_status === "EXPLOITED") {
      tBadge.classList.add("danger");
      tBadge.textContent = "EXPLOITED (UNPROTECTED)";
    } else if (run.outcome_status === "PARTIALLY_MITIGATED") {
      tBadge.classList.add("warn");
      tBadge.textContent = "PARTIALLY MITIGATED";
    } else {
      tBadge.classList.add("safe");
      tBadge.textContent = "PROTECTED";
    }

    document.getElementById("takeaway-headline").textContent = run.outcome_headline;
    document.getElementById("takeaway-before-text").textContent = run.before_summary;
    document.getElementById("takeaway-after-text").textContent = run.after_summary;

    const guidanceEl = document.getElementById("partial-guidance");
    if (run.posture !== "HARDENED" && run.missing_controls.length) {
      guidanceEl.classList.remove("hidden");
      guidanceEl.textContent =
        `Still vulnerable (${run.posture}) — scroll up to the Security Hardening Workbench, ` +
        `apply the missing control(s) (${run.missing_controls.join(", ")}), and re-run to verify the fix.`;
    } else {
      guidanceEl.classList.add("hidden");
    }
  } else {
    takeawayEl.classList.add("hidden");
  }
}

window.goToStep = function (idx) {
  stopAutoPlay();
  appState.stepIndex = idx;
  renderCurrentStep();
};

document.getElementById("btn-prev").addEventListener("click", () => {
  stopAutoPlay();
  if (appState.stepIndex > 0) {
    appState.stepIndex -= 1;
    renderCurrentStep();
  }
});

document.getElementById("btn-next").addEventListener("click", () => {
  stopAutoPlay();
  if (appState.lastRun && appState.stepIndex < appState.lastRun.steps.length - 1) {
    appState.stepIndex += 1;
    renderCurrentStep();
  }
});

document.getElementById("btn-autoplay").addEventListener("click", () => {
  const btn = document.getElementById("btn-autoplay");
  if (appState.autoPlayTimer) {
    stopAutoPlay();
    return;
  }
  if (!appState.lastRun) return;
  btn.classList.add("playing");
  btn.textContent = "Pause Auto-Play";
  appState.autoPlayTimer = setInterval(() => {
    if (!appState.lastRun || appState.stepIndex >= appState.lastRun.steps.length - 1) {
      stopAutoPlay();
      return;
    }
    appState.stepIndex += 1;
    renderCurrentStep();
  }, 2500);
});

document.getElementById("btn-run-attack").addEventListener("click", runAttackWalkthrough);

document.querySelectorAll(".nav-btn").forEach((btn) => {
  btn.addEventListener("click", () => switchView(btn.dataset.view));
});

document.getElementById("btn-reset").addEventListener("click", async () => {
  stopAutoPlay();
  await api("/api/reset", { method: "POST" });
  appState.lastRun = null;
  document.getElementById("ai-response-card").classList.add("hidden");
  document.getElementById("workflow-drawer").classList.add("hidden");
  document.getElementById("workflow-drawer").open = false;
  if (appState.selectedScenarioId && appState.currentView !== "overview") {
    const snap = await api(`/api/state/${appState.currentView}/${appState.selectedScenarioId}`);
    renderWorkbench(snap);
  }
});

async function init() {
  await checkHealth();
  appState.scenarios = await api("/api/scenarios");
  renderOverview();
}

init();
