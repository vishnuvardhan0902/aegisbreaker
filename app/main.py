"""FastAPI entrypoint for OWASP AI Security Demo Hardening Workbench."""

from __future__ import annotations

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
    RunScenarioRequest,
    ScenarioMeta,
    ScenarioStateSnapshot,
    TopicCode,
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

    @app.post("/api/reset")
    def reset_demo(store: DemoStore = Depends(get_store)) -> dict[str, str]:
        store.reset()
        return {"status": "reset"}

    if STATIC_DIR.exists():
        app.mount("/", StaticFiles(directory=str(STATIC_DIR), html=True), name="static")

    return app


app = create_app()
