"""Pydantic contracts for the OWASP AI Security Demo storyboard API."""

from typing import Any, Literal
from pydantic import BaseModel, Field

TopicCode = Literal["LLM02", "LLM08", "ASI07"]
RunMode = Literal["vulnerable", "hardened"]
StepStatus = Literal["INFO", "BYPASSED", "LEAKED", "ENFORCED", "BLOCKED"]


class VisualCard(BaseModel):
    title: str
    badge: str
    highlight: Literal["neutral", "danger", "safe", "muted"] = "neutral"
    body: str
    score: float | None = None


class StoryStep(BaseModel):
    step_number: int
    short_label: str
    headline: str
    explanation: str
    status: StepStatus
    visual_cards: list[VisualCard] = Field(default_factory=list)
    highlighted_leaks: list[str] = Field(default_factory=list)
    technical_details: dict[str, Any] = Field(default_factory=dict)


class DemoRunResponse(BaseModel):
    topic: TopicCode
    scenario_id: str
    scenario_title: str
    direction_tag: str
    mode: RunMode
    outcome_status: Literal["VULNERABLE_EXPLOITED", "HARDENED_PROTECTED"]
    outcome_headline: str
    before_summary: str
    after_summary: str
    final_ai_response: str | None = None
    model_backend: str = "gemma-4"
    steps: list[StoryStep]


class ScenarioMeta(BaseModel):
    topic: TopicCode
    scenario_id: str
    title: str
    direction_tag: str
    short_description: str
    actor_label: str
    default_prompt: str
    supports_custom_query: bool = True
    variants: list[str] = Field(default_factory=list)


class LLM02RunRequest(BaseModel):
    scenario_id: Literal["role_password_leak", "shared_cache_bleed", "memorization_extract"]
    mode: RunMode
    custom_query: str | None = None


class LLM08RunRequest(BaseModel):
    scenario_id: Literal["resume_poison", "cross_tenant_vector", "hidden_prompt_leak"]
    mode: RunMode
    custom_query: str | None = None


class ASI07RunRequest(BaseModel):
    scenario_id: Literal["agent_spoof", "bus_tamper_replay", "registry_hijack"]
    mode: RunMode
    attack_variant: Literal["tamper", "replay"] | None = "tamper"
