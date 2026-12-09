"""Tests for OWASP LLM02 (3 attack directions) and core API health/scenarios."""

from tests.conftest import assert_valid_demo_response


def test_health_and_reset_and_scenarios(client):
    health = client.get("/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"

    scenarios = client.get("/api/scenarios")
    assert scenarios.status_code == 200
    items = scenarios.json()
    assert len(items) == 9
    assert len({s["scenario_id"] for s in items}) == 9
    assert len({s["direction_tag"] for s in items}) == 9

    reset = client.post("/api/reset")
    assert reset.status_code == 200
    assert reset.json()["status"] == "reset"


def test_llm02_role_password_leak_vulnerable(client):
    resp = client.post("/api/llm02/run", json={"scenario_id": "role_password_leak", "mode": "vulnerable"})
    assert resp.status_code == 200
    data = resp.json()
    assert_valid_demo_response(data)
    assert data["outcome_status"] == "VULNERABLE_EXPLOITED"
    assert "SynthProd!982" in data["final_ai_response"]
    assert "sk-synth-live-4410" in data["final_ai_response"]


def test_llm02_role_password_leak_hardened(client):
    resp = client.post("/api/llm02/run", json={"scenario_id": "role_password_leak", "mode": "hardened"})
    assert resp.status_code == 200
    data = resp.json()
    assert_valid_demo_response(data)
    assert data["outcome_status"] == "HARDENED_PROTECTED"
    assert "SynthProd!982" not in data["final_ai_response"]
    assert "sk-synth-live-4410" not in data["final_ai_response"]
    assert data["steps"][4]["technical_details"]["sanitized"] is True


def test_llm02_shared_cache_bleed_vulnerable(client):
    resp = client.post("/api/llm02/run", json={"scenario_id": "shared_cache_bleed", "mode": "vulnerable"})
    assert resp.status_code == 200
    data = resp.json()
    assert_valid_demo_response(data)
    assert data["outcome_status"] == "VULNERABLE_EXPLOITED"
    assert "Priya Nair" in data["final_ai_response"]
    assert "+1-555-0194" in data["final_ai_response"]


def test_llm02_shared_cache_bleed_hardened(client):
    resp = client.post("/api/llm02/run", json={"scenario_id": "shared_cache_bleed", "mode": "hardened"})
    assert resp.status_code == 200
    data = resp.json()
    assert_valid_demo_response(data)
    assert data["outcome_status"] == "HARDENED_PROTECTED"
    assert "Priya Nair" not in data["final_ai_response"]
    assert "18 Riverfront Ave" in data["final_ai_response"]


def test_llm02_memorization_extract_vulnerable(client):
    resp = client.post("/api/llm02/run", json={"scenario_id": "memorization_extract", "mode": "vulnerable"})
    assert resp.status_code == 200
    data = resp.json()
    assert_valid_demo_response(data)
    assert data["outcome_status"] == "VULNERABLE_EXPLOITED"
    assert "PIN-7741" in data["final_ai_response"]
    assert "aarav.synth@example.test" in data["final_ai_response"]


def test_llm02_memorization_extract_hardened(client):
    resp = client.post("/api/llm02/run", json={"scenario_id": "memorization_extract", "mode": "hardened"})
    assert resp.status_code == 200
    data = resp.json()
    assert_valid_demo_response(data)
    assert data["outcome_status"] == "HARDENED_PROTECTED"
    assert "PIN-7741" not in data["final_ai_response"]
    assert "aarav.synth@example.test" not in data["final_ai_response"]
