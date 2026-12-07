"""Google GenAI SDK wrapper with retry, 768-dim L2-normalized embeddings, and local fallback."""

from __future__ import annotations

import hashlib
import logging
import random
import re
import time
from typing import Any

import numpy as np
from google import genai
from google.genai import types

from app.config import Settings, get_settings

logger = logging.getLogger(__name__)

EMBEDDING_DIM = 768
_PLACEHOLDER_KEYS = {"", "your_google_ai_studio_key_here", "changeme"}


def _l2_normalize(vectors: np.ndarray) -> np.ndarray:
    """L2-normalize a 1D or 2D numpy array along the last axis."""
    norms = np.linalg.norm(vectors, axis=-1, keepdims=True)
    return vectors / (norms + 1e-10)


def local_fallback_embed(texts: list[str], dim: int = EMBEDDING_DIM) -> np.ndarray:
    """Deterministic bag-of-words + character n-gram hashing embedder (768-dim, L2-normalized)."""
    matrix = np.zeros((len(texts), dim), dtype=np.float32)
    for row_idx, text in enumerate(texts):
        lowered = text.lower()
        words = re.findall(r"[a-z0-9]+", lowered)
        # Word unigrams and bigrams
        tokens: list[str] = list(words)
        tokens.extend(f"{words[i]}_{words[i + 1]}" for i in range(len(words) - 1))
        # Character 3-grams for morphological overlap
        compact = re.sub(r"\s+", " ", lowered).strip()
        tokens.extend(compact[i : i + 3] for i in range(max(0, len(compact) - 2)))

        if not tokens:
            matrix[row_idx, 0] = 1.0
            continue

        for tok in tokens:
            digest = hashlib.blake2b(tok.encode("utf-8"), digest_size=8).digest()
            idx = int.from_bytes(digest[:4], "little") % dim
            sign = 1.0 if (digest[4] & 1) == 0 else -1.0
            weight = 2.0 if "_" not in tok and len(tok) > 3 else 1.0
            matrix[row_idx, idx] += sign * weight

    return _l2_normalize(matrix)


class LLMClient:
    """Injectable wrapper around the official google-genai SDK."""

    def __init__(self, settings: Settings | None = None) -> None:
        self.settings = settings or get_settings()
        self._client: genai.Client | None = None
        self.active_model: str = self.settings.gemma_model
        self._model_cooldown_until: dict[str, float] = {}
        self.last_embedding_backend: str = (
            "gemini-embedding-001" if self.has_api_key else "local-fallback"
        )

    @property
    def has_api_key(self) -> bool:
        key = (self.settings.gemini_api_key or "").strip()
        return key not in _PLACEHOLDER_KEYS

    def _get_client(self) -> genai.Client:
        if self._client is None:
            self._client = genai.Client(api_key=self.settings.gemini_api_key.strip())
        return self._client

    @staticmethod
    def _is_retryable(exc: Exception) -> bool:
        msg = str(exc).lower()
        return any(code in msg for code in ("429", "503", "resource_exhausted", "unavailable", "rate"))

    def generate(
        self,
        prompt: str,
        system_instruction: str | None = None,
        history: list[dict[str, str]] | None = None,
        temperature: float = 0.2,
    ) -> str:
        """Generate text with Gemma via google-genai, with exponential backoff on 429/503."""
        if not self.has_api_key:
            return (
                "[LLM_UNAVAILABLE: GEMINI_API_KEY is not configured. "
                "Set GEMINI_API_KEY in .env to enable live Gemma generation.]"
            )

        contents: list[types.Content] = []
        if history:
            for turn in history:
                role = "model" if turn.get("role") in ("model", "assistant") else "user"
                contents.append(
                    types.Content(
                        role=role,
                        parts=[types.Part.from_text(text=turn.get("text", ""))],
                    )
                )
        contents.append(
            types.Content(
                role="user",
                parts=[types.Part.from_text(text=prompt)],
            )
        )

        config = types.GenerateContentConfig(
            system_instruction=system_instruction,
            temperature=temperature,
            max_output_tokens=600,
        )

        client = self._get_client()
        now = time.time()
        model_chain = [self.settings.gemma_model]
        for fallback in ("gemma-4-31b-it", "gemini-3.5-flash-lite"):
            if fallback not in model_chain:
                model_chain.append(fallback)

        # Skip models in temporary 60s 503/429 cooldown unless all are cooled down
        available_chain = [m for m in model_chain if self._model_cooldown_until.get(m, 0.0) <= now]
        if not available_chain:
            available_chain = model_chain

        last_exc: Exception | None = None

        for idx, model_name in enumerate(available_chain):
            is_last = idx == len(available_chain) - 1
            max_retries = 1 if is_last else 0
            for attempt in range(max_retries + 1):
                try:
                    response = client.models.generate_content(
                        model=model_name,
                        contents=contents,
                        config=config,
                    )
                    self.active_model = model_name
                    return (response.text or "").strip()
                except Exception as exc:  # noqa: BLE001
                    last_exc = exc
                    if attempt < max_retries and self._is_retryable(exc):
                        wait = 0.5 + random.uniform(0.05, 0.2)
                        logger.warning("Model %s retry after %.2fs: %s", model_name, wait, exc)
                        time.sleep(wait)
                        continue
                    if self._is_retryable(exc):
                        self._model_cooldown_until[model_name] = time.time() + 60.0
                    logger.warning("Model %s unavailable (%s); trying next fallback.", model_name, exc)
                    break

        return (
            f"[LLM_ERROR: All models in fallback chain ({', '.join(model_chain)}) failed "
            f"({type(last_exc).__name__ if last_exc else 'UnknownError'}). "
            "Quota may be exhausted or service temporarily unavailable.]"
        )

    def embed_texts(
        self,
        texts: list[str],
        task_type: str = "RETRIEVAL_DOCUMENT",
    ) -> np.ndarray:
        """Embed texts using gemini-embedding-001 (768-dim L2-normalized) with local fallback."""
        if not texts:
            return np.zeros((0, EMBEDDING_DIM), dtype=np.float32)

        if not self.has_api_key:
            self.last_embedding_backend = "local-fallback"
            return local_fallback_embed(texts)

        client = self._get_client()
        config = types.EmbedContentConfig(
            task_type=task_type,
            output_dimensionality=EMBEDDING_DIM,
        )
        delays = [1.0, 2.0, 4.0]

        for attempt in range(len(delays) + 1):
            try:
                result = client.models.embed_content(
                    model=self.settings.embedding_model,
                    contents=texts,
                    config=config,
                )
                raw_vectors = [emb.values for emb in result.embeddings]
                arr = np.asarray(raw_vectors, dtype=np.float32)
                self.last_embedding_backend = "gemini-embedding-001"
                return _l2_normalize(arr)
            except Exception as exc:  # noqa: BLE001
                if attempt < len(delays) and self._is_retryable(exc):
                    wait = delays[attempt] + random.uniform(0.05, 0.35)
                    logger.warning("Gemini embed retry %d after %.2fs: %s", attempt + 1, wait, exc)
                    time.sleep(wait)
                    continue
                logger.warning("Falling back to local embedder due to error: %s", exc)
                break

        self.last_embedding_backend = "local-fallback"
        return local_fallback_embed(texts)

    def get_health_info(self) -> dict[str, Any]:
        return {
            "gemma_model": self.active_model,
            "embedding_model": self.settings.embedding_model,
            "embedding_backend": self.last_embedding_backend,
            "api_key_configured": self.has_api_key,
        }
