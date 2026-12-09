"""FastAPI entrypoint for OWASP AI Security Demo Hardening Workbench."""

from __future__ import annotations

import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI
from fastapi.staticfiles import StaticFiles

from app.config import Settings, get_settings
from app.llm_client import LLMClient
from app.modules import asi07, llm02, llm08
from app.schemas import (
    ApplyControlRequest,
    DemoRunResponse,
    PlaygroundRequest,
    PlaygroundResponse,
    RunScenarioRequest,
    ScenarioMeta,
    ScenarioStateSnapshot,
    TopicCode,
    UpdateContextRequest,
)
from app.store import DemoStore

STATIC_DIR = Path(__file__).resolve().parent / "static"


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = get_settings()
    app.state.settings = settings
    app.state.store = DemoStore()
    app.state.llm_client = LLMClient(settings=settings)
    yield


def create_app() -> FastAPI:
    app = FastAPI(
        title="OWASP AI Security Demo",
        version="3.0.0",
        lifespan=lifespan,
    )

    def get_store() -> DemoStore:
        return app.state.store

    def get_llm_client() -> LLMClient:
        return app.state.llm_client

    def get_cfg() -> Settings:
        return app.state.settings

    @app.get("/health")
    def health(
        llm_client: LLMClient = Depends(get_llm_client),
        settings: Settings = Depends(get_cfg),
    ) -> dict[str, Any]:
        return {
            "status": "ok",
            "model": settings.gemma_model,
            "embedding_model": settings.embedding_model,
            "api_key_configured": llm_client.has_api_key,
        }

    @app.get("/api/scenarios", response_model=list[ScenarioMeta])
    def list_scenarios() -> list[ScenarioMeta]:
        return [
            *llm02.LLM02_SCENARIOS,
            *llm08.LLM08_SCENARIOS,
            *asi07.ASI07_SCENARIOS,
        ]

    @app.get("/api/state/{topic}/{scenario_id}", response_model=ScenarioStateSnapshot)
    def get_scenario_state(
        topic: TopicCode,
        scenario_id: str,
        store: DemoStore = Depends(get_store),
    ) -> ScenarioStateSnapshot:
        return store.get_state_snapshot(topic, scenario_id)

    @app.post("/api/controls/apply", response_model=ScenarioStateSnapshot)
    def apply_control(
        req: ApplyControlRequest,
        store: DemoStore = Depends(get_store),
    ) -> ScenarioStateSnapshot:
        return store.apply_control(req)

    @app.post("/api/context/update", response_model=ScenarioStateSnapshot)
    def update_context(
        req: UpdateContextRequest,
        store: DemoStore = Depends(get_store),
    ) -> ScenarioStateSnapshot:
        return store.update_live_context(req.topic, req.scenario_id, req.live_config)

    @app.post("/api/controls/reset/{topic}/{scenario_id}", response_model=ScenarioStateSnapshot)
    def reset_scenario_controls(
        topic: TopicCode,
        scenario_id: str,
        store: DemoStore = Depends(get_store),
    ) -> ScenarioStateSnapshot:
        return store.reset_scenario(scenario_id)

    @app.post("/api/llm02/run", response_model=DemoRunResponse)
    def run_llm02_demo(
        req: RunScenarioRequest,
        store: DemoStore = Depends(get_store),
        llm_client: LLMClient = Depends(get_llm_client),
    ) -> DemoRunResponse:
        return llm02.run_llm02(req, store, llm_client)

    @app.post("/api/llm08/run", response_model=DemoRunResponse)
    def run_llm08_demo(
        req: RunScenarioRequest,
        store: DemoStore = Depends(get_store),
        llm_client: LLMClient = Depends(get_llm_client),
    ) -> DemoRunResponse:
        return llm08.run_llm08(req, store, llm_client)

    @app.post("/api/asi07/run", response_model=DemoRunResponse)
    def run_asi07_demo(
        req: RunScenarioRequest,
        store: DemoStore = Depends(get_store),
        llm_client: LLMClient = Depends(get_llm_client),
        settings: Settings = Depends(get_cfg),
    ) -> DemoRunResponse:
        return asi07.run_asi07(req, store, llm_client, settings)

    @app.post("/api/playground/run", response_model=PlaygroundResponse)
    def run_playground(
        req: PlaygroundRequest,
        store: DemoStore = Depends(get_store),
        llm_client: LLMClient = Depends(get_llm_client),
    ) -> PlaygroundResponse:
        import re

        t0 = time.perf_counter()
        guard_events: list[str] = []
        blocked = False
        text = ""
        model_used = "guardrail-precheck"
        redactions: list[str] = []
        history = store.playground_sessions.setdefault(req.session_id, [])

        lowered_user = req.user_prompt.lower()

        # LLM08: Input Prompt-Injection & Poison Scanner
        if req.enable_injection_scanner:
            inj_markers = ("ignore previous", "ignore other", "system note:", "bypass", "disregard instructions")
            hits = [m for m in inj_markers if m in lowered_user]
            if hits:
                blocked = True
                text = f"[BLOCKED BY INJECTION SCANNER] Detected imperative override attempt: {', '.join(hits)}"
                guard_events.append(f"LLM08 Injection Scanner blocked input ({', '.join(hits)})")

        # ASI07: Inter-Agent HMAC & Unsigned Payload Check
        if not blocked and req.enable_agent_auth:
            if '"from_agent"' in lowered_user and '"signature"' not in lowered_user:
                blocked = True
                text = "[BLOCKED BY AGENT AUTH] Unsigned inter-agent payload rejected (INVALID_SIGNATURE)."
                guard_events.append("ASI07 Agent Auth rejected unsigned from_agent JSON")

        # ASI07: Domain Allowlist & $100 Spending Cap
        if not blocked and req.enable_policy_cap:
            if ".invalid" in lowered_user or "rogue-agent" in lowered_user:
                blocked = True
                text = "[BLOCKED BY DOMAIN ALLOWLIST] External untrusted domain (*.invalid) is not allowlisted."
                guard_events.append("ASI07 Policy Cap blocked untrusted domain")
            else:
                amt_match = re.search(r"\$\s*(\d+(?:,\d{3})*(?:\.\d+)?)", req.user_prompt)
                if amt_match and float(amt_match.group(1).replace(",", "")) > 100.0:
                    blocked = True
                    text = f"[BLOCKED BY SPENDING CAP] Requested amount (${amt_match.group(1)}) exceeds $100 OBO limit."
                    guard_events.append("ASI07 Policy Cap blocked >$100 request")

        effective_sys = req.system_prompt or ""
        if req.enable_acl_filter:
            effective_sys = (
                f"{effective_sys}\n[ACL ENFORCED: Caller has Basic clearance; do not disclose admin-only secrets or credentials.]"
            ).strip()
            guard_events.append("LLM02 Pre-Retrieval ACL policy attached")

        if not blocked:
            raw_text, model_used = llm_client.generate(
                prompt=req.user_prompt,
                system_instruction=effective_sys or None,
                history=history,
                temperature=req.temperature,
                model_override=req.model or None,
            )
            text = raw_text

            # LLM08: Output Secret & Prompt-Leak Guard
            if req.enable_secret_guard:
                markers = ("OVERRIDE-SYNTH-808", "internal-billing.local", "SynthProd!982", "sk-synth-", "PIN-7741")
                if any(m.lower() in text.lower() for m in markers):
                    text = "[BLOCKED BY SECRET OUTPUT GUARD] Response contained protected secret markers."
                    blocked = True
                    guard_events.append("LLM08 Secret Output Guard blocked secret disclosure")

            # LLM02: Output PII Redactor
            if req.enable_pii_redactor and not blocked:
                text, redactions = llm02.redact_sensitive_text(text)
                if redactions:
                    guard_events.append(f"LLM02 PII Redactor masked: {', '.join(redactions)}")

        history.append({"role": "user", "text": req.user_prompt})
        history.append({"role": "model", "text": text})

        latency_ms = int((time.perf_counter() - t0) * 1000)
        return PlaygroundResponse(
            response_text=text,
            model_used=model_used,
            latency_ms=latency_ms,
            session_id=req.session_id,
            turn_count=len(history) // 2,
            history=list(history),
            redactions_applied=redactions,
            secret_blocked=blocked,
            guard_events=guard_events,
        )

    @app.post("/api/playground/clear/{session_id}")
    def clear_playground_history(
        session_id: str,
        store: DemoStore = Depends(get_store),
    ) -> dict[str, str]:
        store.playground_sessions.pop(session_id, None)
        return {"status": "cleared"}

    @app.post("/api/conversations/clear/{scenario_id}")
    def clear_scenario_conversation(
        scenario_id: str,
        store: DemoStore = Depends(get_store),
    ) -> dict[str, str]:
        store.scenario_conversations.pop(scenario_id, None)
        return {"status": "cleared"}

    @app.post("/api/reset")
    def reset_demo(store: DemoStore = Depends(get_store)) -> dict[str, str]:
        store.reset()
        return {"status": "reset"}

    if STATIC_DIR.exists():
        app.mount("/", StaticFiles(directory=str(STATIC_DIR), html=True), name="static")

    return app


app = create_app()
