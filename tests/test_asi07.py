"""Tests for OWASP ASI07: Insecure Inter-Agent Communication."""

import time
import uuid

from app.modules.asi07_mesh import sign_envelope, sign_obo_token


def test_asi07_normal_dispatch_both_modes(client):
    for mode in ("vulnerable", "hardened"):
        resp = client.post(
            "/api/asi07/dispatch",
            json={
                "mode": mode,
                "user_id": "user-101",
                "user_role": "support",
                "request_text": "Refund $45 for order ORD-102 due to delayed delivery",
            },
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["status"] == "EXECUTED"
        assert data["auditor_receipt"]["status"] == "EXECUTED"


def test_asi07_vulnerable_allows_spoof_tamper_replay(client):
    dispatch = client.post(
        "/api/asi07/dispatch",
        json={"mode": "vulnerable", "user_id": "user-101", "user_role": "support", "request_text": "Refund $45 for ORD-102"},
    ).json()
    captured = dispatch["captured_envelope"]

    for attack_type in ("spoof", "tamper", "replay"):
        resp = client.post(
            "/api/asi07/attack",
            json={"mode": "vulnerable", "attack_type": attack_type, "captured_envelope": captured},
        )
        assert resp.status_code == 200
        assert resp.json()["status"] == "EXECUTED"


def test_asi07_hardened_blocks_spoof_tamper_replay_and_obo_escalation(client):
    dispatch = client.post(
        "/api/asi07/dispatch",
        json={"mode": "hardened", "user_id": "user-101", "user_role": "support", "request_text": "Refund $45 for ORD-102"},
    ).json()
    captured = dispatch["captured_envelope"]

    # 1. Spoof -> INVALID_SIGNATURE
    spoof_resp = client.post(
        "/api/asi07/attack",
        json={"mode": "hardened", "attack_type": "spoof"},
    )
    assert spoof_resp.status_code == 200
    assert spoof_resp.json()["status"] == "BLOCKED"
    assert spoof_resp.json()["rejection_reason"] == "INVALID_SIGNATURE"

    # 2. Tamper -> INVALID_SIGNATURE
    tamper_resp = client.post(
        "/api/asi07/attack",
        json={"mode": "hardened", "attack_type": "tamper", "captured_envelope": captured},
    )
    assert tamper_resp.status_code == 200
    assert tamper_resp.json()["status"] == "BLOCKED"
    assert tamper_resp.json()["rejection_reason"] == "INVALID_SIGNATURE"

    # 3. Replay -> REPLAY_DETECTED
    replay_resp = client.post(
        "/api/asi07/attack",
        json={"mode": "hardened", "attack_type": "replay", "captured_envelope": captured},
    )
    assert replay_resp.status_code == 200
    assert replay_resp.json()["status"] == "BLOCKED"
    assert replay_resp.json()["rejection_reason"] == "REPLAY_DETECTED"

    # 4. OBO Privilege Escalation: validly signed envelope requesting $5000 with max_refund=100
    now = int(time.time())
    nonce = uuid.uuid4().hex
    payload = {"action": "issue_refund", "order_id": "ORD-102", "amount": 5000.0}
    secret = "test-planner-secret"
    obo_envelope = {
        "from_agent": "planner",
        "to_agent": "executor",
        "timestamp": now,
        "nonce": nonce,
        "user_token": sign_obo_token(
            {"sub": "user-101", "role": "support", "max_refund": 100.0, "exp": now + 300},
            secret,
        ),
        "signature": sign_envelope("planner", "executor", now, nonce, payload, secret),
        "payload": payload,
    }
    obo_resp = client.post(
        "/api/asi07/attack",
        json={"mode": "hardened", "attack_type": "replay", "captured_envelope": obo_envelope},
    )
    assert obo_resp.status_code == 200
    assert obo_resp.json()["status"] == "BLOCKED"
    assert obo_resp.json()["rejection_reason"] == "OBO_LIMIT_EXCEEDED"
