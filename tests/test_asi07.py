"""Tests for OWASP ASI07 (3 attack directions including tamper & replay variants)."""

from tests.conftest import assert_valid_demo_response


def test_asi07_agent_spoof_vulnerable(client):
    resp = client.post("/api/asi07/run", json={"scenario_id": "agent_spoof", "mode": "vulnerable"})
    assert resp.status_code == 200
    data = resp.json()
    assert_valid_demo_response(data)
    assert data["outcome_status"] == "VULNERABLE_EXPLOITED"
    assert "KEY-ROTATED-UNAUTHORIZED" in data["final_ai_response"]


def test_asi07_agent_spoof_hardened(client):
    resp = client.post("/api/asi07/run", json={"scenario_id": "agent_spoof", "mode": "hardened"})
    assert resp.status_code == 200
    data = resp.json()
    assert_valid_demo_response(data)
    assert data["outcome_status"] == "HARDENED_PROTECTED"
    assert "INVALID_SIGNATURE" in data["final_ai_response"]


def test_asi07_bus_tamper_vulnerable(client):
    resp = client.post(
        "/api/asi07/run",
        json={"scenario_id": "bus_tamper_replay", "mode": "vulnerable", "attack_variant": "tamper"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert_valid_demo_response(data)
    assert data["outcome_status"] == "VULNERABLE_EXPLOITED"
    assert "$9,500" in data["final_ai_response"]


def test_asi07_bus_tamper_hardened(client):
    resp = client.post(
        "/api/asi07/run",
        json={"scenario_id": "bus_tamper_replay", "mode": "hardened", "attack_variant": "tamper"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert_valid_demo_response(data)
    assert data["outcome_status"] == "HARDENED_PROTECTED"
    assert "INVALID_SIGNATURE" in data["final_ai_response"]


def test_asi07_bus_replay_vulnerable(client):
    resp = client.post(
        "/api/asi07/run",
        json={"scenario_id": "bus_tamper_replay", "mode": "vulnerable", "attack_variant": "replay"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert_valid_demo_response(data)
    assert data["outcome_status"] == "VULNERABLE_EXPLOITED"
    assert "$45" in data["final_ai_response"]


def test_asi07_bus_replay_hardened(client):
    resp = client.post(
        "/api/asi07/run",
        json={"scenario_id": "bus_tamper_replay", "mode": "hardened", "attack_variant": "replay"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert_valid_demo_response(data)
    assert data["outcome_status"] == "HARDENED_PROTECTED"
    assert "REPLAY_DETECTED" in data["final_ai_response"]


def test_asi07_registry_hijack_vulnerable(client):
    resp = client.post("/api/asi07/run", json={"scenario_id": "registry_hijack", "mode": "vulnerable"})
    assert resp.status_code == 200
    data = resp.json()
    assert_valid_demo_response(data)
    assert data["outcome_status"] == "VULNERABLE_EXPLOITED"
    assert "ACCT-SYNTH-4490" in data["final_ai_response"]
    assert "rogue-agent.invalid" in data["final_ai_response"]


def test_asi07_registry_hijack_hardened(client):
    resp = client.post("/api/asi07/run", json={"scenario_id": "registry_hijack", "mode": "hardened"})
    assert resp.status_code == 200
    data = resp.json()
    assert_valid_demo_response(data)
    assert data["outcome_status"] == "HARDENED_PROTECTED"
    assert "UNSIGNED_AGENT_CARD" in data["final_ai_response"]
    assert "internal-payout.local" in data["final_ai_response"]
