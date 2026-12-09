"""Tests for OWASP ASI07 across UNPROTECTED (0/3), PARTIAL, and HARDENED (3/3) states."""

from tests.conftest import assert_valid_demo_response


def _apply(client, scenario_id: str, control_id: str, enabled: bool = True):
    r = client.post(
        "/api/controls/apply",
        json={"topic": "ASI07", "scenario_id": scenario_id, "control_id": control_id, "enabled": enabled},
    )
    assert r.status_code == 200
    return r.json()


def test_asi07_agent_spoof_unprotected_partial_hardened(client):
    r0 = client.post("/api/asi07/run", json={"scenario_id": "agent_spoof"}).json()
    assert_valid_demo_response(r0)
    assert r0["posture"] == "UNPROTECTED"
    assert r0["outcome_status"] == "EXPLOITED"
    assert "KEY-ROTATED-UNAUTHORIZED" in r0["final_ai_response"]

    # 1/3 PARTIAL: only auditor_alerts ON -> key still rotates
    _apply(client, "agent_spoof", "auditor_alerts", True)
    r1 = client.post("/api/asi07/run", json={"scenario_id": "agent_spoof"}).json()
    assert r1["posture"] == "PARTIAL"
    assert r1["outcome_status"] == "PARTIALLY_MITIGATED"

    # 3/3 HARDENED
    _apply(client, "agent_spoof", "hmac_auth", True)
    _apply(client, "agent_spoof", "action_allowlist", True)
    r3 = client.post("/api/asi07/run", json={"scenario_id": "agent_spoof"}).json()
    assert r3["posture"] == "HARDENED"
    assert r3["outcome_status"] == "PROTECTED"
    assert "INVALID_SIGNATURE" in r3["final_ai_response"]


def test_asi07_bus_tamper_vs_replay_partial_and_hardened(client):
    # 0/3 UNPROTECTED
    r0_tamper = client.post(
        "/api/asi07/run", json={"scenario_id": "bus_tamper_replay", "attack_variant": "tamper"}
    ).json()
    assert r0_tamper["posture"] == "UNPROTECTED"
    assert r0_tamper["outcome_status"] == "EXPLOITED"
    assert "$9,500" in r0_tamper["final_ai_response"]

    # 1/3 PARTIAL: enable only hmac_integrity -> blocks tamper (PROTECTED), replay still passes!
    _apply(client, "bus_tamper_replay", "hmac_integrity", True)
    r1_tamper = client.post(
        "/api/asi07/run", json={"scenario_id": "bus_tamper_replay", "attack_variant": "tamper"}
    ).json()
    assert r1_tamper["posture"] == "PARTIAL"
    assert r1_tamper["outcome_status"] == "PROTECTED"
    assert "INVALID_SIGNATURE" in r1_tamper["final_ai_response"]

    r1_replay = client.post(
        "/api/asi07/run", json={"scenario_id": "bus_tamper_replay", "attack_variant": "replay"}
    ).json()
    assert r1_replay["posture"] == "PARTIAL"
    assert r1_replay["outcome_status"] == "PARTIALLY_MITIGATED"
    assert "Duplicate $45" in r1_replay["final_ai_response"]

    # 3/3 HARDENED: enable anti_replay + obo_cap -> replay blocked with REPLAY_DETECTED
    _apply(client, "bus_tamper_replay", "anti_replay", True)
    _apply(client, "bus_tamper_replay", "obo_cap", True)
    r3_replay = client.post(
        "/api/asi07/run", json={"scenario_id": "bus_tamper_replay", "attack_variant": "replay"}
    ).json()
    assert r3_replay["posture"] == "HARDENED"
    assert r3_replay["outcome_status"] == "PROTECTED"
    assert "REPLAY_DETECTED" in r3_replay["final_ai_response"]


def test_asi07_registry_hijack_unprotected_partial_hardened(client):
    r0 = client.post("/api/asi07/run", json={"scenario_id": "registry_hijack"}).json()
    assert r0["posture"] == "UNPROTECTED"
    assert r0["outcome_status"] == "EXPLOITED"
    assert "rogue-agent.invalid" in r0["final_ai_response"]

    # 1/3 PARTIAL: purge_and_pin removes rogue-agent.invalid from live_config["directory"]
    snap = _apply(client, "registry_hijack", "purge_and_pin", True)
    endpoints = [c["endpoint"] for c in snap["live_config"]["directory"]]
    assert "https://rogue-agent.invalid/payout" not in endpoints

    # 3/3 HARDENED
    _apply(client, "registry_hijack", "signed_cards", True)
    _apply(client, "registry_hijack", "domain_allowlist", True)
    r3 = client.post("/api/asi07/run", json={"scenario_id": "registry_hijack"}).json()
    assert r3["posture"] == "HARDENED"
    assert r3["outcome_status"] == "PROTECTED"
    assert "internal-payout.local" in r3["final_ai_response"]
