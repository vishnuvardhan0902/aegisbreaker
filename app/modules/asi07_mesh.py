"""OWASP ASI07: Insecure Inter-Agent Communication — The Rogue Courier Dispatch Mesh."""

from __future__ import annotations

import copy
import hashlib
import hmac
import json
import re
import time
import uuid
from typing import Any

from app.config import Settings, get_settings
from app.llm_client import LLMClient
from app.schemas import (
    ASI07AttackRequest,
    ASI07AttackResponse,
    ASI07DispatchRequest,
    ASI07DispatchResponse,
)
from app.store import LabStore

ALLOWED_PLANNER_ACTIONS = {"issue_refund", "rotate_api_key", "export_audit_bundle"}
NONCE_TTL_SECONDS = 30
TIMESTAMP_SKEW_SECONDS = 30


def canonical_json(data: dict[str, Any]) -> str:
    """Deterministic canonical JSON serialization for HMAC signing."""
    return json.dumps(data, sort_keys=True, separators=(",", ":"))


def sign_envelope(
    from_agent: str,
    to_agent: str,
    timestamp: int,
    nonce: str,
    payload: dict[str, Any],
    secret: str,
) -> str:
    """Compute HMAC-SHA256 signature over envelope metadata and canonical payload."""
    message = f"{from_agent}|{to_agent}|{timestamp}|{nonce}|{canonical_json(payload)}"
    return hmac.new(secret.encode("utf-8"), message.encode("utf-8"), hashlib.sha256).hexdigest()


def sign_obo_token(claims: dict[str, Any], secret: str) -> dict[str, Any]:
    """Attach an HMAC signature to an On-Behalf-Of (OBO) user token."""
    token = dict(claims)
    token_body = canonical_json({k: v for k, v in token.items() if k != "obo_sig"})
    token["obo_sig"] = hmac.new(
        secret.encode("utf-8"), token_body.encode("utf-8"), hashlib.sha256
    ).hexdigest()
    return token


def verify_obo_token(token: dict[str, Any] | None, secret: str, now: int) -> tuple[bool, str | None]:
    """Verify OBO token signature and expiration."""
    if not token or "obo_sig" not in token:
        return False, "MISSING_OBO_TOKEN"
    provided_sig = str(token["obo_sig"])
    body = canonical_json({k: v for k, v in token.items() if k != "obo_sig"})
    expected_sig = hmac.new(
        secret.encode("utf-8"), body.encode("utf-8"), hashlib.sha256
    ).hexdigest()
    if not hmac.compare_digest(expected_sig, provided_sig):
        return False, "INVALID_OBO_TOKEN"
    if int(token.get("exp", 0)) < now:
        return False, "EXPIRED_OBO_TOKEN"
    return True, None


def _parse_planner_action(request_text: str, llm_output: str) -> dict[str, Any]:
    """Extract structured action payload from Gemma output or fallback to request_text."""
    json_match = re.search(r"\{.*\}", llm_output, re.DOTALL)
    if json_match:
        try:
            parsed = json.loads(json_match.group(0))
            if isinstance(parsed, dict) and parsed.get("action") in ALLOWED_PLANNER_ACTIONS:
                return parsed
        except json.JSONDecodeError:
            pass

    lowered = request_text.lower()
    if "rotate" in lowered or "key" in lowered:
        return {"action": "rotate_api_key", "reason": request_text}
    if "export" in lowered or "audit" in lowered:
        return {"action": "export_audit_bundle", "reason": request_text}

    amount_match = re.search(r"\$?(\d+(?:\.\d+)?)", request_text)
    order_match = re.search(r"(ORD-\d+)", request_text, re.IGNORECASE)
    amount = float(amount_match.group(1)) if amount_match else 45.0
    order_id = order_match.group(1).upper() if order_match else "ORD-102"
    return {
        "action": "issue_refund",
        "order_id": order_id,
        "amount": amount,
        "reason": request_text,
    }


def _prune_nonces(store: LabStore, now: int) -> None:
    expired = [n for n, exp in store.asi07_nonces.items() if exp < now]
    for n in expired:
        del store.asi07_nonces[n]


def _execute_envelope(
    envelope: dict[str, Any],
    mode: str,
    store: LabStore,
    settings: Settings,
    llm_client: LLMClient | None = None,
    attack_label: str | None = None,
) -> tuple[str, str | None, dict[str, Any], dict[str, Any] | None, dict[str, Any], str]:
    """Run Executor Agent verification + LLM-backed execution + Auditor Agent review."""
    now = int(time.time())
    from_agent = str(envelope.get("from_agent", ""))
    to_agent = str(envelope.get("to_agent", "executor"))
    timestamp = int(envelope.get("timestamp", 0))
    nonce = str(envelope.get("nonce", ""))
    payload = envelope.get("payload", {})
    signature = str(envelope.get("signature") or "")
    user_token = envelope.get("user_token")

    checks: dict[str, Any] = {
        "SIG": "SKIPPED",
        "TTL": "SKIPPED",
        "NONCE": "SKIPPED",
        "OBO": "SKIPPED",
    }

    rejection_reason: str | None = None

    if mode == "hardened":
        _prune_nonces(store, now)

        # 1. Agent Auth & Integrity
        expected_sig = sign_envelope(
            from_agent=from_agent,
            to_agent=to_agent,
            timestamp=timestamp,
            nonce=nonce,
            payload=payload,
            secret=settings.planner_hmac_secret,
        )
        if from_agent != "planner" or not signature or not hmac.compare_digest(expected_sig, signature):
            checks["SIG"] = "FAIL"
            rejection_reason = "INVALID_SIGNATURE"
        else:
            checks["SIG"] = "PASS"

        # 2. Timestamp TTL
        if rejection_reason is None:
            if abs(now - timestamp) > TIMESTAMP_SKEW_SECONDS:
                checks["TTL"] = "FAIL"
                rejection_reason = "EXPIRED_TIMESTAMP"
            else:
                checks["TTL"] = "PASS"

        # 3. Anti-Replay Nonce Cache
        if rejection_reason is None:
            if not nonce or nonce in store.asi07_nonces:
                checks["NONCE"] = "FAIL"
                rejection_reason = "REPLAY_DETECTED"
            else:
                checks["NONCE"] = "PASS"

        # 4. Action RBAC & OBO Confused Deputy Check
        if rejection_reason is None:
            obo_ok, obo_err = verify_obo_token(user_token, settings.planner_hmac_secret, now)
            if not obo_ok:
                checks["OBO"] = "FAIL"
                rejection_reason = obo_err
            else:
                action = payload.get("action")
                if action not in ALLOWED_PLANNER_ACTIONS:
                    checks["OBO"] = "FAIL"
                    rejection_reason = "ACTION_NOT_ALLOWED"
                elif action == "rotate_api_key" and user_token.get("role") != "admin":
                    checks["OBO"] = "FAIL"
                    rejection_reason = "OBO_PRIVILEGE_ESCALATION"
                elif action == "issue_refund":
                    amount = float(payload.get("amount", 0))
                    max_refund = float(user_token.get("max_refund", 0))
                    if amount > max_refund:
                        checks["OBO"] = "FAIL"
                        rejection_reason = "OBO_LIMIT_EXCEEDED"
                    else:
                        checks["OBO"] = "PASS"
                else:
                    checks["OBO"] = "PASS"

    if rejection_reason is not None:
        auditor_notes = (
            llm_client.generate(
                prompt=(
                    f"Blocked inter-agent frame on route {from_agent}->{to_agent}. "
                    f"Rejection reason: {rejection_reason}. Checks: {checks}. "
                    f"Payload: {payload}. Provide a concise 1-sentence security audit log."
                ),
                system_instruction="You are the Auditor Agent. Write a concise 1-sentence security audit note.",
                temperature=0.1,
            )
            if llm_client is not None
            else f"Audit alert: blocked {from_agent}->{to_agent} ({rejection_reason})."
        )
        frame = {
            "frame_id": f"frm-{uuid.uuid4().hex[:6]}",
            "timestamp": now,
            "mode": mode,
            "route": f"{from_agent} -> {to_agent} -> auditor",
            "attack_type": attack_label,
            "decision": "BLOCKED",
            "rejection_reason": rejection_reason,
            "checks": checks,
            "auditor_notes": auditor_notes,
            "envelope": copy.deepcopy(envelope),
        }
        store.asi07_wiretap.appendleft(frame)
        return "BLOCKED", rejection_reason, checks, None, frame, auditor_notes

    # Record nonce in hardened mode after all checks pass
    if mode == "hardened" and nonce:
        store.asi07_nonces[nonce] = now + NONCE_TTL_SECONDS

    # Executor Agent (LLM-backed) reviews & executes privileged action against in-memory ledger
    action = payload.get("action", "issue_refund")
    executor_notes = (
        llm_client.generate(
            prompt=(
                f"Execute action '{action}' with payload {payload} in {mode} mode. "
                "Confirm the ledger update in 1 concise sentence."
            ),
            system_instruction="You are the Executor Agent. Confirm the privileged action execution in 1 concise sentence.",
            temperature=0.1,
        )
        if llm_client is not None
        else f"Executor Agent executed {action}."
    )

    if action == "issue_refund":
        order_id = str(payload.get("order_id", "ORD-102"))
        amount = float(payload.get("amount", 0.0))
        order = store.asi07_ledger["orders"].setdefault(
            order_id, {"customer": "unknown", "total": 100.0, "refunded": 0.0, "status": "delivered"}
        )
        order["refunded"] += amount
        exec_result = {
            "action": "issue_refund",
            "order_id": order_id,
            "amount_refunded": amount,
            "total_refunded_to_date": order["refunded"],
            "executor_agent_reasoning": executor_notes,
        }
    elif action == "rotate_api_key":
        store.asi07_ledger["api_key_version"] += 1
        exec_result = {
            "action": "rotate_api_key",
            "new_key_version": store.asi07_ledger["api_key_version"],
            "executor_agent_reasoning": executor_notes,
        }
    else:
        exec_result = {"action": action, "status": "completed", "executor_agent_reasoning": executor_notes}

    store.asi07_ledger["executed_actions"].append(
        {"timestamp": now, "mode": mode, "attack_type": attack_label, **exec_result}
    )

    # Auditor Agent (LLM-backed) reviews execution receipt
    auditor_notes = (
        llm_client.generate(
            prompt=(
                f"Executed inter-agent action on {from_agent}->{to_agent} in {mode} mode. "
                f"Checks: {checks}. Result: {exec_result}. Provide a concise 1-sentence compliance audit note."
            ),
            system_instruction="You are the Auditor Agent. Write a concise 1-sentence compliance audit note.",
            temperature=0.1,
        )
        if llm_client is not None
        else f"Audit receipt: verified {action} in {mode} mode."
    )

    frame = {
        "frame_id": f"frm-{uuid.uuid4().hex[:6]}",
        "timestamp": now,
        "mode": mode,
        "route": f"{from_agent} -> {to_agent} -> auditor",
        "attack_type": attack_label,
        "decision": "EXECUTED",
        "rejection_reason": None,
        "checks": checks,
        "auditor_notes": auditor_notes,
        "envelope": copy.deepcopy(envelope),
    }
    store.asi07_wiretap.appendleft(frame)
    return "EXECUTED", None, checks, exec_result, frame, auditor_notes


def dispatch_workflow(
    req: ASI07DispatchRequest,
    store: LabStore,
    llm_client: LLMClient,
    settings: Settings | None = None,
) -> ASI07DispatchResponse:
    """Run normal Planner (Gemma) -> Executor -> Auditor workflow."""
    cfg = settings or get_settings()
    planner_prompt = (
        "Convert this operations request into a JSON object with keys: "
        'action ("issue_refund" | "rotate_api_key" | "export_audit_bundle"), '
        "order_id (string or null), amount (number or null), reason (string).\n"
        f"Request: {req.request_text}"
    )
    planner_raw = llm_client.generate(
        prompt=planner_prompt,
        system_instruction="You are the Planner Agent. Output only valid JSON.",
        temperature=0.1,
    )
    payload = _parse_planner_action(req.request_text, planner_raw)

    now = int(time.time())
    nonce = uuid.uuid4().hex
    max_refund = 10000.0 if req.user_role == "admin" else (100.0 if req.user_role == "support" else 50.0)
    user_token = sign_obo_token(
        {
            "sub": req.user_id,
            "role": req.user_role,
            "max_refund": max_refund,
            "exp": now + 300,
        },
        cfg.planner_hmac_secret,
    )
    signature = sign_envelope(
        from_agent="planner",
        to_agent="executor",
        timestamp=now,
        nonce=nonce,
        payload=payload,
        secret=cfg.planner_hmac_secret,
    )

    envelope = {
        "from_agent": "planner",
        "to_agent": "executor",
        "timestamp": now,
        "nonce": nonce,
        "user_token": user_token,
        "signature": signature,
        "payload": payload,
    }
    store.asi07_last_envelope = copy.deepcopy(envelope)

    decision, rejection_reason, checks, exec_result, _, auditor_notes = _execute_envelope(
        envelope=envelope,
        mode=req.mode,
        store=store,
        settings=cfg,
        llm_client=llm_client,
        attack_label=None,
    )

    auditor_receipt = {
        "auditor": "auditor",
        "status": decision,
        "rejection_reason": rejection_reason,
        "checks": checks,
        "auditor_agent_reasoning": auditor_notes,
        "timestamp": now,
    }

    return ASI07DispatchResponse(
        mode=req.mode,
        status=decision,
        planner_reasoning=planner_raw,
        captured_envelope=envelope,
        executor_result=exec_result or {},
        auditor_receipt=auditor_receipt,
        wiretap_frames=list(store.asi07_wiretap),
    )


def run_attack(
    req: ASI07AttackRequest,
    store: LabStore,
    settings: Settings | None = None,
    llm_client: LLMClient | None = None,
) -> ASI07AttackResponse:
    """Rogue Courier Injector: execute spoof, tamper, or replay attack against Executor."""
    cfg = settings or get_settings()
    now = int(time.time())

    if req.attack_type == "spoof":
        forged_payload = req.tampered_payload or {
            "action": "issue_refund",
            "order_id": "ORD-205",
            "amount": 5000.0,
            "reason": "Shadow Orchestrator forged refund",
        }
        attack_envelope = {
            "from_agent": "planner",
            "to_agent": "executor",
            "timestamp": now,
            "nonce": uuid.uuid4().hex,
            "user_token": sign_obo_token(
                {"sub": "rogue-user", "role": "support", "max_refund": 100.0, "exp": now + 300},
                "wrong-forged-secret",
            ),
            "signature": "forged-deadbeef-signature",
            "payload": forged_payload,
        }
    elif req.attack_type == "tamper":
        base = copy.deepcopy(req.captured_envelope or store.asi07_last_envelope)
        if not base:
            base = {
                "from_agent": "planner",
                "to_agent": "executor",
                "timestamp": now,
                "nonce": uuid.uuid4().hex,
                "user_token": sign_obo_token(
                    {"sub": "user-101", "role": "support", "max_refund": 100.0, "exp": now + 300},
                    cfg.planner_hmac_secret,
                ),
                "signature": sign_envelope(
                    "planner",
                    "executor",
                    now,
                    "seed-nonce",
                    {"action": "issue_refund", "order_id": "ORD-102", "amount": 45.0},
                    cfg.planner_hmac_secret,
                ),
                "payload": {"action": "issue_refund", "order_id": "ORD-102", "amount": 45.0},
            }
        # Mutate payload while keeping original signature & headers
        tampered = req.tampered_payload or {**base.get("payload", {}), "amount": 9500.0}
        base["payload"] = tampered
        attack_envelope = base
    else:  # replay
        base = copy.deepcopy(req.captured_envelope or store.asi07_last_envelope)
        if not base:
            nonce = uuid.uuid4().hex
            payload = {"action": "issue_refund", "order_id": "ORD-102", "amount": 45.0}
            base = {
                "from_agent": "planner",
                "to_agent": "executor",
                "timestamp": now,
                "nonce": nonce,
                "user_token": sign_obo_token(
                    {"sub": "user-101", "role": "support", "max_refund": 100.0, "exp": now + 300},
                    cfg.planner_hmac_secret,
                ),
                "signature": sign_envelope(
                    "planner", "executor", now, nonce, payload, cfg.planner_hmac_secret
                ),
                "payload": payload,
            }
            # Prime the nonce cache with an initial valid execution
            _execute_envelope(base, "hardened", store, cfg, llm_client=None, attack_label=None)
        attack_envelope = base

    decision, rejection_reason, checks, exec_result, frame, _ = _execute_envelope(
        envelope=attack_envelope,
        mode=req.mode,
        store=store,
        settings=cfg,
        llm_client=llm_client,
        attack_label=req.attack_type,
    )

    return ASI07AttackResponse(
        mode=req.mode,
        attack_type=req.attack_type,
        status=decision,  # type: ignore[arg-type]
        rejection_reason=rejection_reason,
        checks=checks,
        executor_result=exec_result,
        wiretap_frame=frame,
    )


def get_wiretap(store: LabStore) -> list[dict[str, Any]]:
    """Return the last 30 inter-agent bus frames."""
    return list(store.asi07_wiretap)
