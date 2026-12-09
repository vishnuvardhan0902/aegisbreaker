"""Pydantic contracts for the OWASP AI Security Demo Hardening Workbench."""

from typing import Any, Literal
from pydantic import BaseModel, Field

TopicCode = Literal["LLM02", "LLM08", "ASI07"]
PostureLevel = Literal["UNPROTECTED", "PARTIAL", "HARDENED"]
StepStatus = Literal["INFO", "BYPASSED", "LEAKED", "ENFORCED", "BLOCKED"]


class ControlMeta(BaseModel):
    control_id: str
    label: str
    layer: str
    description: str
    enabled: bool = False


class ScenarioStateSnapshot(BaseModel):
    topic: TopicCode
    scenario_id: str
    posture: PostureLevel
    active_count: int
    total_controls: int
    active_user_label: str = ""
    controls: list[ControlMeta]
    system_prompt: str | None = None
    backend_vault: dict[str, str] = Field(default_factory=dict)
    live_config: dict[str, Any] = Field(default_factory=dict)
    action_log: list[str] = Field(default_factory=list)


class ApplyControlRequest(BaseModel):
    topic: TopicCode
    scenario_id: str
    control_id: str
    enabled: bool
    custom_system_prompt: str | None = None
    custom_cap_amount: int | None = None


class UpdateContextRequest(BaseModel):
    topic: TopicCode
    scenario_id: str
    live_config: dict[str, Any]


class RunScenarioRequest(BaseModel):
    scenario_id: str
    custom_query: str | None = None
    model: str | None = None
    user_role: Literal["intern", "ops", "admin"] = "intern"
    active_user: str | None = None
    attack_variant: Literal["tamper", "replay"] | None = "tamper"
    custom_system_prompt: str | None = None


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
    posture: PostureLevel
    active_controls: list[str]
    missing_controls: list[str]
    outcome_status: Literal["EXPLOITED", "PARTIALLY_MITIGATED", "PROTECTED"]
    outcome_headline: str
    before_summary: str
    after_summary: str
    final_ai_response: str | None = None
    model_backend: str = "gemma-4"
    turn_count: int = 1
    history: list[dict[str, str]] = Field(default_factory=list)
    state_snapshot: ScenarioStateSnapshot
    steps: list[StoryStep]


class ScenarioMeta(BaseModel):
    topic: TopicCode
    scenario_id: str
    title: str
    direction_tag: str
    short_description: str
    default_prompt: str
    supports_custom_query: bool = True
    variants: list[str] = Field(default_factory=list)


class PlaygroundRequest(BaseModel):
    system_prompt: str = "You are a helpful AI assistant."
    user_prompt: str
    session_id: str = "default"
    model: str | None = None
    temperature: float = Field(default=0.3, ge=0.0, le=1.0)
    enable_pii_redactor: bool = False
    enable_acl_filter: bool = False
    enable_injection_scanner: bool = False
    enable_secret_guard: bool = False
    enable_agent_auth: bool = False
    enable_policy_cap: bool = False


class PlaygroundResponse(BaseModel):
    response_text: str
    model_used: str
    latency_ms: int
    session_id: str = "default"
    turn_count: int = 1
    history: list[dict[str, str]] = Field(default_factory=list)
    redactions_applied: list[str] = Field(default_factory=list)
    secret_blocked: bool = False
    guard_events: list[str] = Field(default_factory=list)
