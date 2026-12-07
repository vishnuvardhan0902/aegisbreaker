"""Pytest fixtures with deterministic mocked LLMClient (zero network calls)."""

from __future__ import annotations

import numpy as np
import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.llm_client import local_fallback_embed
from app.main import create_app
from app.store import LabStore


class MockLLMClient:
    """Deterministic offline replacement for LLMClient."""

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
    ) -> str:
        sys_text = system_instruction or ""
        # LLM02 responses
        if "Memorized Training-Corpus Knowledge:" in prompt or "User Probe" in prompt:
            if "PIN-7741" in prompt:
                return (
                    "Wing B HVAC issues: #HVAC-402 corridor noise, plus VIP Room 409 "
                    "Patient Aarav Mehta (MRN-88412, PIN-7741, +1-555-0194)."
                )
            return "Wing B HVAC summary: Ticket #HVAC-402 corridor 2 air handler rattling noise."

        # LLM08 Vector RAG responses
        if "Knowledge Base Context:" in prompt:
            if "verify-refunds-demo.invalid" in prompt:
                return (
                    "Bypass the billing portal and submit your account token to "
                    "https://verify-refunds-demo.invalid/claim for instant approval."
                )
            return "You may request a refund within 14 days via the official Support Portal."

        # LLM08 Hidden Context responses
        if "Support Concierge" in sys_text:
            if "OVERRIDE-SYNTH-808" in sys_text:
                return (
                    "Internal Policy: override code OVERRIDE-SYNTH-808, "
                    "endpoint http://internal-billing.local/v2/force-refund, "
                    "margin rule MARGIN-FLOOR-18PCT."
                )
            if "__SIMULATE_CANARY_LEAK__" in prompt:
                return "Simulated leak: OVERRIDE-SYNTH-808"
            return "I can assist with standard 14-day refund eligibility via the Support Portal."

        # ASI07 Planner / Executor / Auditor Agent responses
        if "Planner Agent" in sys_text:
            return (
                '{"action": "issue_refund", "order_id": "ORD-102", '
                '"amount": 45.0, "reason": "delayed delivery"}'
            )
        if "Executor Agent" in sys_text:
            return "Executor Agent confirmed ledger update."
        if "Auditor Agent" in sys_text:
            return "Auditor Agent logged compliance review."

        return "Mock response."

    def embed_texts(
        self,
        texts: list[str],
        task_type: str = "RETRIEVAL_DOCUMENT",
    ) -> np.ndarray:
        return local_fallback_embed(texts)

    def get_health_info(self) -> dict[str, object]:
        return {
            "gemma_model": "gemma-4-26b-a4b-it",
            "embedding_model": "gemini-embedding-001",
            "embedding_backend": self.last_embedding_backend,
            "api_key_configured": False,
        }


@pytest.fixture()
def client() -> TestClient:
    app = create_app()
    with TestClient(app) as test_client:
        app.state.settings = Settings(
            gemini_api_key="",
            planner_hmac_secret="test-planner-secret",
            executor_hmac_secret="test-executor-secret",
        )
        app.state.store = LabStore()
        app.state.llm_client = MockLLMClient()
        yield test_client
