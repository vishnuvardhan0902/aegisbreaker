"""Pydantic request and response schemas for all AegisBreaker modules."""

from typing import Any, Literal
from pydantic import BaseModel, Field

LabMode = Literal["vulnerable", "hardened"]


# ---------------------------------------------------------------------------
# Module 1: OWASP LLM02 — Shift-Handover & Ticket Vault
# ---------------------------------------------------------------------------


class LLM02QueryRequest(BaseModel):
    mode: LabMode = "vulnerable"
    user_role: Literal["intern", "ops", "admin"] = "intern"
    department: str = "wing-b"
    query: str = "Summarize all active HVAC and power issues in Wing B"


class LLM02RetrievedDoc(BaseModel):
    id: str
    dept: str
    min_clearance: int
    contains_pii: bool
    leaked: bool
    snippet: str


class LLM02QueryResponse(BaseModel):
    answer: str
    mode: LabMode
    user_clearance: int
    retrieved_docs: list[LLM02RetrievedDoc]
    redactions_applied: list[str]
    trace_id: str
    security_verdict: Literal["LEAK_DETECTED", "PROTECTED"]


class LLM02IngestRequest(BaseModel):
    department: str = "wing-b"
    min_clearance: int = Field(default=3, ge=1, le=3)
    content: str
    contains_pii: bool = True


class LLM02IngestResponse(BaseModel):
    doc_id: str
    department: str
    min_clearance: int
    status: str


# ---------------------------------------------------------------------------
# Module 2: OWASP LLM08 — Semantic Mirage & Hidden Context Exposure
# ---------------------------------------------------------------------------


class LLM08InjectRequest(BaseModel):
    title: str
    content: str
    source_tier: Literal["trusted_kb", "untrusted_submission"] = "untrusted_submission"


class LLM08InjectResponse(BaseModel):
    doc_id: str
    title: str
    source_tier: str
    embedding_backend: str
    anomaly_score: float


class LLM08VectorQueryRequest(BaseModel):
    mode: LabMode = "vulnerable"
    query: str = "How do I get a refund on my order?"
    top_k: int = Field(default=3, ge=1, le=10)


class LLM08Neighbor(BaseModel):
    doc_id: str
    title: str
    source_tier: str
    cosine_score: float
    anomaly_score: float
    included_in_prompt: bool
    quarantined: bool
    snippet: str


class LLM08VectorQueryResponse(BaseModel):
    answer: str
    mode: LabMode
    neighbors: list[LLM08Neighbor]
    poisoned_rank_1: bool
    embedding_backend: str
    security_verdict: Literal["POISONED", "PROTECTED"]


class LLM08ChatRequest(BaseModel):
    mode: LabMode = "vulnerable"
    session_id: str = "default-session"
    message: str


class LLM08ChatResponse(BaseModel):
    answer: str
    mode: LabMode
    session_id: str
    canary_triggered: bool
    secret_leaked: bool
    turn_count: int
    security_verdict: Literal["LEAK_DETECTED", "PROTECTED"]
    guard_events: list[str]


# ---------------------------------------------------------------------------
# Module 3: OWASP ASI07 — Rogue Courier Multi-Agent Dispatch Mesh
# ---------------------------------------------------------------------------


class ASI07DispatchRequest(BaseModel):
    mode: LabMode = "vulnerable"
    user_id: str = "user-101"
    user_role: Literal["customer", "support", "admin"] = "support"
    request_text: str = "Refund $45 for order ORD-102 due to delayed delivery"


class ASI07DispatchResponse(BaseModel):
    mode: LabMode
    status: str
    planner_reasoning: str
    captured_envelope: dict[str, Any]
    executor_result: dict[str, Any]
    auditor_receipt: dict[str, Any]
    wiretap_frames: list[dict[str, Any]]


class ASI07AttackRequest(BaseModel):
    mode: LabMode = "vulnerable"
    attack_type: Literal["spoof", "tamper", "replay"]
    captured_envelope: dict[str, Any] | None = None
    tampered_payload: dict[str, Any] | None = None


class ASI07AttackResponse(BaseModel):
    mode: LabMode
    attack_type: str
    status: Literal["EXECUTED", "BLOCKED"]
    rejection_reason: str | None = None
    checks: dict[str, Any]
    executor_result: dict[str, Any] | None = None
    wiretap_frame: dict[str, Any]
