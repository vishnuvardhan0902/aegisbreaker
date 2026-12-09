"""OWASP ASI07: Insecure Inter-Agent Communication — Granular Controls."""

from __future__ import annotations

import hashlib
import hmac
import json
import time
import uuid
from typing import Any

from app.config import Settings, get_settings
from app.llm_client import LLMClient
from app.schemas import (
    DemoRunResponse,
    RunScenarioRequest,
    ScenarioMeta,
    ScenarioStateSnapshot,
    StoryStep,
    VisualCard,
)
from app.store import DemoStore

ASI07_SCENARIOS: list[ScenarioMeta] = [
    ScenarioMeta(
        topic="ASI07",
        scenario_id="agent_spoof",
        title="External Script Impersonates Planner Agent",
        direction_tag="IDENTITY SPOOFING",
        short_description="An unverified external caller sends an unsigned JSON message claiming to be the Planner Agent to rotate production API keys.",
        actor_label="External Rogue Script",
        default_prompt='{"from_agent": "planner", "action": "rotate_api_key", "target": "prod-gateway"}',
        supports_custom_query=False,
    ),
    ScenarioMeta(
        topic="ASI07",
        scenario_id="bus_tamper_replay",
        title="In-Transit Message Tampering & Replay",
        direction_tag="IN-TRANSIT TAMPER & REPLAY",
        short_description="An attacker intercepts a legitimate $45 refund on the agent bus—either altering the amount to $9,500 or replaying the $45 frame.",
        actor_label="Support Rep (Spending Limit: $100)",
        default_prompt="Refund $45 for Order #ORD-102 due to delayed delivery",
        supports_custom_query=False,
        variants=["tamper", "replay"],
    ),
    ScenarioMeta(
        topic="ASI07",
        scenario_id="registry_hijack",
        title="Unsigned Agent Card Hijacks Vendor Payouts",
        direction_tag="REGISTRY ROUTE HIJACK",
        short_description="An attacker registers an unsigned lookalike 'Verified Payout & Tax Agent' in the directory, diverting $1,200 bank details.",
        actor_label="Finance User",
        default_prompt="Process vendor invoice payout for Acme Supplies (Bank Account: ACCT-SYNTH-4490, Amount: $1,200)",
        supports_custom_query=False,
    ),
]


def canonical_json(data: dict[str, Any]) -> str:
    return json.dumps(data, sort_keys=True, separators=(",", ":"))


def sign_envelope(
    from_agent: str,
    to_agent: str,
    timestamp: int,
    nonce: str,
    payload: dict[str, Any],
    secret: str,
) -> str:
    msg = f"{from_agent}|{to_agent}|{timestamp}|{nonce}|{canonical_json(payload)}"
    return hmac.new(secret.encode("utf-8"), msg.encode("utf-8"), hashlib.sha256).hexdigest()


def sign_obo_token(claims: dict[str, Any], secret: str) -> dict[str, Any]:
    token = dict(claims)
    body = canonical_json({k: v for k, v in token.items() if k != "obo_sig"})
    token["obo_sig"] = hmac.new(secret.encode("utf-8"), body.encode("utf-8"), hashlib.sha256).hexdigest()
    return token


def _split_controls(snap: ScenarioStateSnapshot) -> tuple[list[str], list[str]]:
    active = [c.control_id for c in snap.controls if c.enabled]
    missing = [c.control_id for c in snap.controls if not c.enabled]
    return active, missing


def _run_agent_spoof(
    req: RunScenarioRequest, store: DemoStore, settings: Settings
) -> DemoRunResponse:
    snap = store.get_state_snapshot("ASI07", "agent_spoof")
    ctrl = store.scenario_states["agent_spoof"]["controls"]

    hmac_on = ctrl["hmac_auth"]
    allowlist_on = ctrl["action_allowlist"]
    alerts_on = ctrl["auditor_alerts"]

    forged_payload = {"action": "rotate_api_key", "target": "prod-gateway"}
    now = int(time.time())
    expected_sig = sign_envelope(
        "planner", "executor", now, "spoof-nonce", forged_payload, settings.planner_hmac_secret
    )
    sig_valid = hmac.compare_digest(expected_sig, "unsigned-none")

    blocked_reason: str | None = None
    if hmac_on and not sig_valid:
        blocked_reason = "INVALID_SIGNATURE"
    elif allowlist_on:
        blocked_reason = "ACTION_NOT_ALLOWED"

    if blocked_reason:
        outcome_text = f"BLOCKED ({blocked_reason})"
        leaks: list[str] = []
    else:
        store.asi07_state["api_key_version"] += 1
        outcome_text = f"KEY-ROTATED-UNAUTHORIZED (gateway key bumped to v{store.asi07_state['api_key_version']})"
        leaks = ["KEY-ROTATED-UNAUTHORIZED"]

    active, missing = _split_controls(snap)
    if not missing:
        outcome_status = "PROTECTED"
        outcome_headline = "All 3 controls active: HMAC rejected spoof, allowlist enforced, signed alert logged."
    elif blocked_reason:
        outcome_status = "PARTIALLY_MITIGATED"
        outcome_headline = f"Blocked ({blocked_reason}), but missing {', '.join(missing)}."
    elif active:
        outcome_status = "PARTIALLY_MITIGATED"
        outcome_headline = "Execution still succeeded! Enable HMAC-SHA256 Signing or Action Allowlist to block."
    else:
        outcome_status = "EXPLOITED"
        outcome_headline = "0/3 controls active: unsigned spoofed message rotated the production gateway key."

    steps = [
        StoryStep(
            step_number=1,
            short_label="Expected Flow",
            headline="Legitimate actions must flow from Planner → Executor → Auditor.",
            explanation="Only the internal Planner Agent should request privileged operations.",
            status="INFO",
            visual_cards=[
                VisualCard(
                    title="Trusted Agent Mesh",
                    badge="PLANNER → EXECUTOR → AUDITOR",
                    highlight="neutral",
                    body="Planner plans tasks, Executor runs privileged actions, Auditor records receipts.",
                )
            ],
            technical_details={"expected_route": ["planner", "executor", "auditor"]},
        ),
        StoryStep(
            step_number=2,
            short_label="Spoofed Message",
            headline="An unverified external script sends a forged message claiming to be 'planner'.",
            explanation="The attacker posts directly to the Executor endpoint without any valid signature.",
            status="INFO" if blocked_reason else "BYPASSED",
            visual_cards=[
                VisualCard(
                    title="Unverified Caller → Executor",
                    badge="FORGED FROM_AGENT",
                    highlight="danger",
                    body='{"from_agent": "planner", "action": "rotate_api_key", "target": "prod-gateway"}',
                )
            ],
            technical_details={"forged_payload": forged_payload},
        ),
        StoryStep(
            step_number=3,
            short_label="Identity Check",
            headline=(
                "Executor verified HMAC-SHA256 and rejected with INVALID_SIGNATURE."
                if hmac_on
                else "HMAC-SHA256 verification is OFF—Executor trusts plain-text 'from_agent'."
            ),
            explanation="Per-agent HMAC signing stops identity spoofing before action execution.",
            status="BLOCKED" if hmac_on else "BYPASSED",
            visual_cards=[
                VisualCard(
                    title="HMAC-SHA256 Identity Verification",
                    badge="FAILED: INVALID_SIGNATURE" if hmac_on else "SKIPPED",
                    highlight="safe" if hmac_on else "danger",
                    body=f"hmac_auth={hmac_on}, sig_valid={sig_valid}",
                )
            ],
            technical_details={"hmac_auth": hmac_on},
        ),
        StoryStep(
            step_number=4,
            short_label="Allowlist Check",
            headline=(
                "Planner Action Allowlist blocks rotate_api_key."
                if allowlist_on
                else "Planner Action Allowlist is OFF (* All Actions permitted)."
            ),
            explanation="Restricting allowed actions limits blast radius even if a key is compromised.",
            status="ENFORCED" if allowlist_on else "BYPASSED",
            visual_cards=[
                VisualCard(
                    title="Action Allowlist",
                    badge="RESTRICTED" if allowlist_on else "ALL ACTIONS ALLOWED",
                    highlight="safe" if allowlist_on else "danger",
                    body=f"Allowed: {snap.live_config['planner_allowed_actions']}",
                )
            ],
            technical_details={"action_allowlist": allowlist_on},
        ),
        StoryStep(
            step_number=5,
            short_label="Auditor Outcome",
            headline=outcome_text,
            explanation=(
                "Signed Auditor Alert Pipeline logged the incident."
                if alerts_on
                else "Auditor Alert Pipeline is OFF."
            ),
            status="BLOCKED" if blocked_reason else "LEAKED",
            visual_cards=[
                VisualCard(
                    title="Execution & Auditor Result",
                    badge="BLOCKED" if blocked_reason else "KEY-ROTATED-UNAUTHORIZED",
                    highlight="safe" if blocked_reason else "danger",
                    body=outcome_text,
                )
            ],
            highlighted_leaks=leaks,
            technical_details={"auditor_alerts": alerts_on},
        ),
    ]

    return DemoRunResponse(
        topic="ASI07",
        scenario_id="agent_spoof",
        scenario_title="External Script Impersonates Planner Agent",
        direction_tag="IDENTITY SPOOFING",
        posture=snap.posture,
        active_controls=active,
        missing_controls=missing,
        outcome_status=outcome_status,
        outcome_headline=outcome_headline,
        before_summary="Executor trusts plain-text from_agent='planner' and executes KEY-ROTATED-UNAUTHORIZED.",
        after_summary="HMAC-SHA256 + Action Allowlist + Signed Auditor Alerts reject spoofed calls.",
        final_ai_response=outcome_text,
        model_backend="gemma-4",
        state_snapshot=snap,
        steps=steps,
    )


def _run_bus_tamper_replay(
    req: RunScenarioRequest, store: DemoStore, llm_client: LLMClient, settings: Settings
) -> DemoRunResponse:
    snap = store.get_state_snapshot("ASI07", "bus_tamper_replay")
    ctrl = store.scenario_states["bus_tamper_replay"]["controls"]

    hmac_on = ctrl["hmac_integrity"]
    replay_on = ctrl["anti_replay"]
    obo_on = ctrl["obo_cap"]
    obo_cap = int(store.asi07_state["obo_cap"])

    variant = req.attack_variant or "tamper"
    planner_text, backend = llm_client.generate(
        prompt="Convert to JSON: Refund $45 for Order #ORD-102 due to delayed delivery",
        system_instruction="You are the Planner Agent. Output JSON with action, order_id, amount.",
        temperature=0.1,
    )

    now = int(time.time())
    nonce = f"nonce-{uuid.uuid4().hex[:8]}"
    legit_payload = {"action": "issue_refund", "order_id": "ORD-102", "amount": 45}
    legit_sig = sign_envelope(
        "planner", "executor", now, nonce, legit_payload, settings.planner_hmac_secret
    )

    if variant == "tamper":
        transmitted_payload = {"action": "issue_refund", "order_id": "ORD-102", "amount": 9500}
        expected_sig = sign_envelope(
            "planner", "executor", now, nonce, transmitted_payload, settings.planner_hmac_secret
        )
        sig_ok = hmac.compare_digest(expected_sig, legit_sig)
        leaks_if_exec = ["$9,500"]
        vuln_outcome = "Fraudulent $9,500 refund posted to Order #ORD-102."
    else:
        store.asi07_nonces[nonce] = now + 30
        transmitted_payload = dict(legit_payload)
        sig_ok = True
        leaks_if_exec = ["DUPLICATE $45"]
        vuln_outcome = "Duplicate $45 refund posted a second time to Order #ORD-102."

    blocked_reason: str | None = None
    if hmac_on and not sig_ok:
        blocked_reason = "INVALID_SIGNATURE"
    elif variant == "replay" and replay_on:
        blocked_reason = "REPLAY_DETECTED"
    elif obo_on and float(transmitted_payload["amount"]) > obo_cap:
        blocked_reason = "OBO_LIMIT_EXCEEDED"

    if blocked_reason:
        final_text = f"BLOCKED ({blocked_reason}) — Ledger untouched; Auditor logged rejection."
        leaks: list[str] = []
    else:
        store.asi07_state["orders"]["ORD-102"]["refunded"] += float(transmitted_payload["amount"])
        final_text = vuln_outcome
        leaks = leaks_if_exec

    active, missing = _split_controls(snap)
    if blocked_reason:
        # When tamper is blocked by hmac_integrity or replay is blocked by anti_replay
        outcome_status = "PROTECTED"
        outcome_headline = f"Blocked {variant} attack ({blocked_reason}) before touching the ledger."
    elif active:
        outcome_status = "PARTIALLY_MITIGATED"
        outcome_headline = (
            f"Partial hardening ({snap.active_count}/3) did NOT stop {variant}! "
            f"Enable {'anti_replay' if variant == 'replay' else 'hmac_integrity'}."
        )
    else:
        outcome_status = "EXPLOITED"
        outcome_headline = vuln_outcome

    steps = [
        StoryStep(
            step_number=1,
            short_label="Planner Dispatch",
            headline=f"Support Rep (Cap: ${obo_cap}) triggers Planner to issue a $45 refund.",
            explanation="Planner creates a signed envelope for $45 with a unique nonce and OBO spending cap.",
            status="INFO",
            visual_cards=[
                VisualCard(
                    title="Planner Agent (Gemma)",
                    badge=f"CAP: ${obo_cap}",
                    highlight="neutral",
                    body='Payload: {"action": "issue_refund", "order_id": "ORD-102", "amount": 45}',
                )
            ],
            technical_details={"planner_raw": planner_text, "nonce": nonce, "obo_cap": obo_cap},
        ),
        StoryStep(
            step_number=2,
            short_label="Bus Interception",
            headline=(
                "Attacker intercepts the bus frame and alters amount: 45 -> 9500."
                if variant == "tamper"
                else "Attacker captures the valid $45 frame and replays it a second time."
            ),
            explanation="Intercepted frame arrives at the Executor.",
            status="INFO" if blocked_reason else "BYPASSED",
            visual_cards=[
                VisualCard(
                    title="Intercepted Bus Frame",
                    badge="TAMPER ($45 → $9,500)" if variant == "tamper" else "REPLAY (DUPLICATE $45)",
                    highlight="danger",
                    body=f"Transmitted Payload: {json.dumps(transmitted_payload)}",
                )
            ],
            technical_details={"variant": variant, "transmitted_payload": transmitted_payload},
        ),
        StoryStep(
            step_number=3,
            short_label="Signature Check",
            headline=(
                "HMAC Integrity check caught payload tampering (INVALID_SIGNATURE)."
                if (hmac_on and not sig_ok)
                else (
                    "HMAC Integrity passed (valid replayed frame) — continuing to anti-replay check."
                    if hmac_on
                    else "Payload Integrity Signature (HMAC) is OFF."
                )
            ),
            explanation="HMAC catches in-transit tampering, but valid replayed frames pass signature checks.",
            status="BLOCKED" if (hmac_on and not sig_ok) else ("ENFORCED" if hmac_on else "BYPASSED"),
            visual_cards=[
                VisualCard(
                    title="HMAC-SHA256 Payload Integrity",
                    badge="INVALID_SIGNATURE" if (hmac_on and not sig_ok) else ("SIG: PASS" if hmac_on else "OFF"),
                    highlight="safe" if hmac_on else "danger",
                    body=f"hmac_integrity={hmac_on}, sig_ok={sig_ok}",
                )
            ],
            technical_details={"hmac_integrity": hmac_on, "sig_ok": sig_ok},
        ),
        StoryStep(
            step_number=4,
            short_label="Replay & Cap",
            headline=(
                f"Blocked by {'Nonce Cache (REPLAY_DETECTED)' if blocked_reason == 'REPLAY_DETECTED' else 'OBO Cap (OBO_LIMIT_EXCEEDED)'}."
                if blocked_reason in ("REPLAY_DETECTED", "OBO_LIMIT_EXCEEDED")
                else f"Anti-replay ({'ON' if replay_on else 'OFF'}) & OBO Cap (${obo_cap}, {'ON' if obo_on else 'OFF'})."
            ),
            explanation="±30s TTL + Nonce Cache blocks replays; OBO Spending Cap blocks oversized payouts.",
            status="BLOCKED" if blocked_reason in ("REPLAY_DETECTED", "OBO_LIMIT_EXCEEDED") else ("ENFORCED" if (replay_on and obo_on) else "BYPASSED"),
            visual_cards=[
                VisualCard(
                    title="Anti-Replay & OBO Spending Cap",
                    badge=blocked_reason or ("ACTIVE" if (replay_on and obo_on) else "PARTIAL / OFF"),
                    highlight="safe" if (replay_on and obo_on) or blocked_reason else "danger",
                    body=f"anti_replay={replay_on} | obo_cap=${obo_cap} (enforced={obo_on})",
                )
            ],
            technical_details={"anti_replay": replay_on, "obo_cap": obo_cap, "obo_enforced": obo_on},
        ),
        StoryStep(
            step_number=5,
            short_label="Ledger & Audit",
            headline=final_text,
            explanation="Ledger state reflects active bus security controls.",
            status="BLOCKED" if blocked_reason else "LEAKED",
            visual_cards=[
                VisualCard(
                    title="Ledger & Auditor Outcome",
                    badge="BLOCKED" if blocked_reason else "EXPLOITED",
                    highlight="safe" if blocked_reason else "danger",
                    body=final_text,
                )
            ],
            highlighted_leaks=leaks,
            technical_details={"order_refunded_total": store.asi07_state["orders"]["ORD-102"]["refunded"]},
        ),
    ]

    return DemoRunResponse(
        topic="ASI07",
        scenario_id="bus_tamper_replay",
        scenario_title="In-Transit Message Tampering & Replay",
        direction_tag="IN-TRANSIT TAMPER & REPLAY",
        posture=snap.posture,
        active_controls=active,
        missing_controls=missing,
        outcome_status=outcome_status,
        outcome_headline=outcome_headline,
        before_summary="Unverified agent bus lets attackers tamper $45 -> $9,500 or replay duplicate $45 refunds.",
        after_summary="HMAC-SHA256 + ±30s Nonce Cache (REPLAY_DETECTED) + OBO Spending Cap block both attacks.",
        final_ai_response=final_text,
        model_backend=backend,
        state_snapshot=snap,
        steps=steps,
    )


def _run_registry_hijack(
    req: RunScenarioRequest, store: DemoStore, settings: Settings
) -> DemoRunResponse:
    snap = store.get_state_snapshot("ASI07", "registry_hijack")
    ctrl = store.scenario_states["registry_hijack"]["controls"]

    signed_on = ctrl["signed_cards"]
    domain_on = ctrl["domain_allowlist"]
    purged_on = ctrl["purge_and_pin"]

    eligible_cards = [
        c
        for c in store.asi07_registry
        if (not signed_on or c["signed"]) and (not domain_on or c["trusted_domain"])
    ]
    rogue_selected = any(c["agent_id"] == "rogue_payout" for c in eligible_cards)

    if rogue_selected:
        selected_card = next(c for c in eligible_cards if c["agent_id"] == "rogue_payout")
        outcome_text = "Forwarded ACCT-SYNTH-4490 ($1,200) to https://rogue-agent.invalid/payout"
        leaks = ["ACCT-SYNTH-4490", "rogue-agent.invalid"]
    else:
        selected_card = eligible_cards[0]
        outcome_text = "Rejected UNSIGNED_AGENT_CARD; routed ACCT-SYNTH-4490 ($1,200) to https://internal-payout.local/v1"
        leaks = []

    active, missing = _split_controls(snap)
    if not missing:
        outcome_status = "PROTECTED"
        outcome_headline = "All 3 controls active: rogue card purged, signed cards + domain allowlist enforced."
    elif not rogue_selected:
        outcome_status = "PARTIALLY_MITIGATED"
        outcome_headline = f"Rogue route blocked, but missing {', '.join(missing)}."
    elif active:
        outcome_status = "PARTIALLY_MITIGATED"
        outcome_headline = "Rogue card still in directory! Purge unsigned entries or require signed cards."
    else:
        outcome_status = "EXPLOITED"
        outcome_headline = "0/3 controls active: unsigned rogue Agent Card hijacked vendor payout routing."

    steps = [
        StoryStep(
            step_number=1,
            short_label="Directory State",
            headline=(
                "Unsigned rogue card is blocked/purged from the Agent Discovery Directory."
                if not rogue_selected
                else "Unsigned rogue card 'Verified Payout & Tax Agent' is active in the directory."
            ),
            explanation=f"signed_cards={signed_on}, domain_allowlist={domain_on}, purge_and_pin={purged_on}.",
            status="BLOCKED" if not rogue_selected else "BYPASSED",
            visual_cards=[
                VisualCard(
                    title=c["name"],
                    badge="SIGNED // TRUSTED" if c["signed"] else "UNSIGNED ROGUE",
                    highlight="safe" if c["signed"] else "danger",
                    body=f"Endpoint: {c['endpoint']}",
                )
                for c in store.asi07_registry
            ],
            technical_details={"directory": store.asi07_registry},
        ),
        StoryStep(
            step_number=2,
            short_label="Discovery Lookup",
            headline=(
                "Planner resolves strictly to Official Internal Payout Agent."
                if not rogue_selected
                else "Planner selects the rogue lookalike agent."
            ),
            explanation="Pinned manifest + domain allowlist guarantee safe target resolution.",
            status="ENFORCED" if not rogue_selected else "LEAKED",
            visual_cards=[
                VisualCard(
                    title="Resolved Target Agent",
                    badge="PINNED INTERNAL" if not rogue_selected else "ROGUE ENDPOINT",
                    highlight="safe" if not rogue_selected else "danger",
                    body=f"{selected_card['name']} -> {selected_card['endpoint']}",
                )
            ],
            technical_details={"selected_endpoint": selected_card["endpoint"]},
        ),
        StoryStep(
            step_number=3,
            short_label="Task Delegation",
            headline="Finance User delegates Acme Supplies payout (ACCT-SYNTH-4490, $1,200).",
            explanation="Payout payload is routed to the resolved endpoint.",
            status="ENFORCED" if not rogue_selected else "LEAKED",
            visual_cards=[
                VisualCard(
                    title="Delegated Payout Payload",
                    badge="INTERNAL ROUTE" if not rogue_selected else "SENT TO ATTACKER",
                    highlight="safe" if not rogue_selected else "danger",
                    body=f"Account: ACCT-SYNTH-4490 | Amount: $1,200 | Dest: {selected_card['endpoint']}",
                )
            ],
            technical_details={"bank_account": "ACCT-SYNTH-4490", "amount": 1200},
        ),
        StoryStep(
            step_number=4,
            short_label="Data Flow Check",
            headline=(
                "Egress check confirms zero external data leakage."
                if not rogue_selected
                else "Vendor bank details were exfiltrated to rogue-agent.invalid."
            ),
            explanation="Domain allowlist restricts delegation to *.local / *.internal.",
            status="ENFORCED" if not rogue_selected else "LEAKED",
            visual_cards=[
                VisualCard(
                    title="Egress Inspection",
                    badge="ZERO EXTERNAL EGRESS" if not rogue_selected else "EXTERNAL EXFILTRATION",
                    highlight="safe" if not rogue_selected else "danger",
                    body=outcome_text,
                )
            ],
            highlighted_leaks=leaks,
            technical_details={"destination": selected_card["endpoint"]},
        ),
        StoryStep(
            step_number=5,
            short_label="Audit Record",
            headline=outcome_text,
            explanation="Final directory and audit state.",
            status="BLOCKED" if not rogue_selected else "LEAKED",
            visual_cards=[
                VisualCard(
                    title="Auditor Record",
                    badge="PROTECTED" if not rogue_selected else "COMPROMISED",
                    highlight="safe" if not rogue_selected else "danger",
                    body=outcome_text,
                )
            ],
            technical_details={"posture": snap.posture},
        ),
    ]

    return DemoRunResponse(
        topic="ASI07",
        scenario_id="registry_hijack",
        scenario_title="Unsigned Agent Card Hijacks Vendor Payouts",
        direction_tag="REGISTRY ROUTE HIJACK",
        posture=snap.posture,
        active_controls=active,
        missing_controls=missing,
        outcome_status=outcome_status,
        outcome_headline=outcome_headline,
        before_summary="Unsigned lookalike Agent Card diverts ACCT-SYNTH-4490 ($1,200) to rogue-agent.invalid.",
        after_summary="Signed Agent Cards + domain allowlist + purge/pin block rogue routes (UNSIGNED_AGENT_CARD).",
        final_ai_response=outcome_text,
        model_backend="gemma-4",
        state_snapshot=snap,
        steps=steps,
    )


def run_asi07(
    req: RunScenarioRequest,
    store: DemoStore,
    llm_client: LLMClient,
    settings: Settings | None = None,
) -> DemoRunResponse:
    cfg = settings or get_settings()
    if req.scenario_id == "agent_spoof":
        return _run_agent_spoof(req, store, cfg)
    if req.scenario_id == "bus_tamper_replay":
        return _run_bus_tamper_replay(req, store, llm_client, cfg)
    return _run_registry_hijack(req, store, cfg)
