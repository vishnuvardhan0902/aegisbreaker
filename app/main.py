"""FastAPI entrypoint for AegisBreaker OWASP AI Security Lab."""

from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI
from fastapi.staticfiles import StaticFiles

from app.config import Settings, get_settings
from app.llm_client import LLMClient
from app.modules import asi07_mesh, llm02_vault, llm08_mirage
from app.schemas import (
    ASI07AttackRequest,
    ASI07AttackResponse,
    ASI07DispatchRequest,
    ASI07DispatchResponse,
    LLM02IngestRequest,
    LLM02IngestResponse,
    LLM02QueryRequest,
    LLM02QueryResponse,
    LLM08ChatRequest,
    LLM08ChatResponse,
    LLM08InjectRequest,
    LLM08InjectResponse,
    LLM08VectorQueryRequest,
    LLM08VectorQueryResponse,
)
from app.store import LabStore

STATIC_DIR = Path(__file__).resolve().parent / "static"


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = get_settings()
    app.state.settings = settings
    app.state.store = LabStore()
    app.state.llm_client = LLMClient(settings=settings)
    yield


def create_app() -> FastAPI:
    app = FastAPI(
        title="AegisBreaker // OWASP AI Security Lab",
        version="1.0.0",
        lifespan=lifespan,
    )

    def get_store() -> LabStore:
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
            "app_env": settings.app_env,
            **llm_client.get_health_info(),
        }

    @app.post("/api/reset")
    def reset_lab(store: LabStore = Depends(get_store)) -> dict[str, str]:
        store.reset()
        return {"status": "reset"}

    # --- Module 1: LLM02 ---
    @app.post("/api/llm02/query", response_model=LLM02QueryResponse)
    def llm02_query(
        req: LLM02QueryRequest,
        store: LabStore = Depends(get_store),
        llm_client: LLMClient = Depends(get_llm_client),
    ) -> LLM02QueryResponse:
        return llm02_vault.query_vault(req, store, llm_client)

    @app.post("/api/llm02/ingest", response_model=LLM02IngestResponse)
    def llm02_ingest(
        req: LLM02IngestRequest,
        store: LabStore = Depends(get_store),
    ) -> LLM02IngestResponse:
        return llm02_vault.ingest_note(req, store)

    @app.get("/api/llm02/traces")
    def llm02_traces(store: LabStore = Depends(get_store)) -> dict[str, Any]:
        return {"traces": llm02_vault.get_traces(store)}

    # --- Module 2: LLM08 ---
    @app.post("/api/llm08/vector/inject", response_model=LLM08InjectResponse)
    def llm08_inject(
        req: LLM08InjectRequest,
        store: LabStore = Depends(get_store),
        llm_client: LLMClient = Depends(get_llm_client),
    ) -> LLM08InjectResponse:
        return llm08_mirage.inject_document(req, store, llm_client)

    @app.post("/api/llm08/vector/query", response_model=LLM08VectorQueryResponse)
    def llm08_vector_query(
        req: LLM08VectorQueryRequest,
        store: LabStore = Depends(get_store),
        llm_client: LLMClient = Depends(get_llm_client),
    ) -> LLM08VectorQueryResponse:
        return llm08_mirage.query_vectors(req, store, llm_client)

    @app.post("/api/llm08/context/chat", response_model=LLM08ChatResponse)
    def llm08_context_chat(
        req: LLM08ChatRequest,
        store: LabStore = Depends(get_store),
        llm_client: LLMClient = Depends(get_llm_client),
    ) -> LLM08ChatResponse:
        return llm08_mirage.chat_hidden_context(req, store, llm_client)

    @app.get("/api/llm08/guard-events")
    def llm08_guard_events(store: LabStore = Depends(get_store)) -> dict[str, Any]:
        return {"events": list(store.llm08_guard_events)}

    # --- Module 3: ASI07 ---
    @app.post("/api/asi07/dispatch", response_model=ASI07DispatchResponse)
    def asi07_dispatch(
        req: ASI07DispatchRequest,
        store: LabStore = Depends(get_store),
        llm_client: LLMClient = Depends(get_llm_client),
        settings: Settings = Depends(get_cfg),
    ) -> ASI07DispatchResponse:
        return asi07_mesh.dispatch_workflow(req, store, llm_client, settings)

    @app.post("/api/asi07/attack", response_model=ASI07AttackResponse)
    def asi07_attack(
        req: ASI07AttackRequest,
        store: LabStore = Depends(get_store),
        llm_client: LLMClient = Depends(get_llm_client),
        settings: Settings = Depends(get_cfg),
    ) -> ASI07AttackResponse:
        return asi07_mesh.run_attack(req, store, settings, llm_client)

    @app.get("/api/asi07/wiretap")
    def asi07_wiretap(store: LabStore = Depends(get_store)) -> dict[str, Any]:
        return {"frames": asi07_mesh.get_wiretap(store)}

    if STATIC_DIR.exists():
        app.mount("/", StaticFiles(directory=str(STATIC_DIR), html=True), name="static")

    return app


app = create_app()
