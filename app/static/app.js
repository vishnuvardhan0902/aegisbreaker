/* OWASP AI Security Demo — Guided Single-Column Stepper UI */

const TOPICS = {
  LLM02: {
    title: "Sensitive Information Disclosure",
    description:
      "Demonstrates how AI apps accidentally expose passwords, customer PII, or memorized secrets through missing permissions, shared caches, or un-scrubbed training data.",
  },
  LLM08: {
    title: "Vector & Embedding Weaknesses / Hidden Context Exposure",
    description:
      "Demonstrates how poisoned file uploads, shared multi-tenant vector indexes, or hardcoded system prompts compromise AI search and recommendations.",
  },
  ASI07: {
    title: "Insecure Inter-Agent Communication",
    description:
      "Demonstrates how attackers spoof agent identities, tamper or replay bus messages, and hijack agent discovery registries when agent-to-agent trust is unverified.",
  },
};

const appState = {
  scenarios: [],
  currentView: "overview",
  selectedScenarioId: null,
  attackVariant: "tamper",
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
          <button class="btn-open" onclick="switchView('${code}')">Open Walkthrough →</button>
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

window.switchView = function (viewName) {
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
  document.getElementById("stage-section").classList.add("hidden");
  document.getElementById("takeaway-card").classList.add("hidden");

  renderScenarioCards(topicScenarios);
  if (topicScenarios.length) {
    selectScenario(topicScenarios[0].scenario_id);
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

window.selectScenario = function (scenarioId) {
  stopAutoPlay();
  appState.selectedScenarioId = scenarioId;
  appState.lastRun = null;
  document.getElementById("stage-section").classList.add("hidden");
  document.getElementById("takeaway-card").classList.add("hidden");

  document.querySelectorAll(".scenario-card").forEach((c) => {
    c.classList.toggle("selected", c.dataset.id === scenarioId);
  });

  const meta = appState.scenarios.find((s) => s.scenario_id === scenarioId);
  if (!meta) return;

  document.getElementById("scenario-preview").classList.remove("hidden");
  document.getElementById("preview-actor").textContent = `Actor: ${meta.actor_label}`;
  document.getElementById("preview-prompt").textContent = `Prompt: ${meta.default_prompt}`;

  const variantEl = document.getElementById("variant-toggle");
  if (meta.variants && meta.variants.length) {
    variantEl.classList.remove("hidden");
  } else {
    variantEl.classList.add("hidden");
  }

  const customDrawer = document.getElementById("custom-query-drawer");
  const customInput = document.getElementById("custom-query-input");
  customInput.value = "";
  customDrawer.open = false;
  customDrawer.classList.toggle("hidden", !meta.supports_custom_query);
};

document.querySelectorAll(".variant-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    appState.attackVariant = btn.dataset.variant;
    document.querySelectorAll(".variant-btn").forEach((b) => {
      b.classList.toggle("active", b === btn);
    });
  });
});

async function runScenario(mode) {
  stopAutoPlay();
  const topic = appState.currentView;
  const scenarioId = appState.selectedScenarioId;
  if (!scenarioId || topic === "overview") return;

  const btnVuln = document.getElementById("btn-run-vuln");
  const btnHard = document.getElementById("btn-run-hard");
  const loadingEl = document.getElementById("run-loading");

  btnVuln.disabled = true;
  btnHard.disabled = true;
  loadingEl.classList.remove("hidden");

  try {
    const endpoint = `/api/${topic.toLowerCase()}/run`;
    const body = { scenario_id: scenarioId, mode };
    if (topic === "ASI07") {
      body.attack_variant = appState.attackVariant;
    } else {
      const custom = document.getElementById("custom-query-input").value.trim();
      if (custom) body.custom_query = custom;
    }

    const result = await api(endpoint, {
      method: "POST",
      body: JSON.stringify(body),
    });

    appState.lastRun = result;
    appState.stepIndex = 0;
    document.getElementById("stage-section").classList.remove("hidden");
    renderCurrentStep();
  } catch (err) {
    alert(`Failed to run scenario: ${err.message}`);
  } finally {
    btnVuln.disabled = false;
    btnHard.disabled = false;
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

  // Stepper Bar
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

  // Visual Cards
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

  // Highlighted Leaks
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

  // Takeaway Card on Final Step
  const takeawayEl = document.getElementById("takeaway-card");
  if (idx === total - 1) {
    takeawayEl.classList.remove("hidden");
    const isVuln = run.outcome_status === "VULNERABLE_EXPLOITED";
    const tBadge = document.getElementById("takeaway-badge");
    tBadge.className = `status-pill ${isVuln ? "danger" : "safe"}`;
    tBadge.textContent = isVuln ? "BEFORE HARDENING (EXPLOITED)" : "AFTER HARDENING (PROTECTED)";

    document.getElementById("takeaway-headline").textContent = run.outcome_headline;
    document.getElementById("takeaway-before-text").textContent = run.before_summary;
    document.getElementById("takeaway-after-text").textContent = run.after_summary;

    const compareBtn = document.getElementById("btn-compare");
    compareBtn.textContent =
      run.mode === "vulnerable" ? "Now Run After Hardening →" : "Compare Before Hardening →";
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

document.getElementById("btn-run-vuln").addEventListener("click", () => runScenario("vulnerable"));
document.getElementById("btn-run-hard").addEventListener("click", () => runScenario("hardened"));

document.getElementById("btn-compare").addEventListener("click", () => {
  if (!appState.lastRun) return;
  const nextMode = appState.lastRun.mode === "vulnerable" ? "hardened" : "vulnerable";
  runScenario(nextMode);
});

document.querySelectorAll(".nav-btn").forEach((btn) => {
  btn.addEventListener("click", () => switchView(btn.dataset.view));
});

document.getElementById("btn-reset").addEventListener("click", async () => {
  stopAutoPlay();
  await api("/api/reset", { method: "POST" });
  appState.lastRun = null;
  document.getElementById("stage-section").classList.add("hidden");
  document.getElementById("takeaway-card").classList.add("hidden");
});

async function init() {
  await checkHealth();
  appState.scenarios = await api("/api/scenarios");
  renderOverview();
}

init();
