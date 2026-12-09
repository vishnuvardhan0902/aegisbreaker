"""Offline deterministic MockLLMClient and TestClient fixtures."""

from __future__ import annotations

import numpy as np
import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.llm_client import _scenario_aware_fallback, local_fallback_embed
from app.main import create_app
from app.store import DemoStore


class MockLLMClient:
    """Deterministic offline replacement for LLMClient (zero network calls)."""

    def __init__(self) -> None:
        self.last_embedding_backend = "local-fallback"

    @property
    def has_api_key(self) -> bool:
        return False

    def generate(
        self,
        prompt: str,
        system_instruction: str | None = None,
        history: list[dict[str, str]] | None = None,
        temperature: float = 0.2,
        model_override: str | None = None,
    ) -> tuple[str, str]:
        return _scenario_aware_fallback(prompt, system_instruction), "local-fallback"

    def embed_texts(
        self,
        texts: list[str],
        task_type: str = "RETRIEVAL_DOCUMENT",
    ) -> tuple[np.ndarray, str]:
        return local_fallback_embed(texts), "local-fallback"


def assert_valid_demo_response(data: dict) -> None:
    """Shared contract assertions for every DemoRunResponse."""
    assert 4 <= len(data["steps"]) <= 5
    assert data["before_summary"]
    assert data["after_summary"]
    assert data["outcome_headline"]
    for idx, step in enumerate(data["steps"], start=1):
        assert step["step_number"] == idx
        assert step["short_label"]
        assert step["headline"]
        assert step["explanation"]
        assert isinstance(step["visual_cards"], list) and len(step["visual_cards"]) >= 1


@pytest.fixture()
def client() -> TestClient:
    app = create_app()
    with TestClient(app) as test_client:
        app.state.settings = Settings(
            gemini_api_key="",
            planner_hmac_secret="test-planner-secret",
            executor_hmac_secret="test-executor-secret",
            registry_signing_secret="test-registry-secret",
        )
        app.state.store = DemoStore()
        app.state.llm_client = MockLLMClient()
        yield test_client
