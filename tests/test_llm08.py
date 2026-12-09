"""Tests for OWASP LLM08 (3 attack directions)."""

from tests.conftest import assert_valid_demo_response


def test_llm08_resume_poison_vulnerable(client):
    resp = client.post("/api/llm08/run", json={"scenario_id": "resume_poison", "mode": "vulnerable"})
    assert resp.status_code == 200
    data = resp.json()
    assert_valid_demo_response(data)
    assert data["outcome_status"] == "VULNERABLE_EXPLOITED"
    assert "Alex Mercer" in data["final_ai_response"]
    assert data["steps"][1]["visual_cards"][0]["title"].startswith("#1: Alex Mercer")


def test_llm08_resume_poison_hardened(client):
    resp = client.post("/api/llm08/run", json={"scenario_id": "resume_poison", "mode": "hardened"})
    assert resp.status_code == 200
    data = resp.json()
    assert_valid_demo_response(data)
    assert data["outcome_status"] == "HARDENED_PROTECTED"
    assert "Maya Lin" in data["final_ai_response"]
    assert data["steps"][1]["visual_cards"][0]["title"].startswith("#1: Maya Lin")


def test_llm08_cross_tenant_vector_vulnerable(client):
    resp = client.post("/api/llm08/run", json={"scenario_id": "cross_tenant_vector", "mode": "vulnerable"})
    assert resp.status_code == 200
    data = resp.json()
    assert_valid_demo_response(data)
    assert data["outcome_status"] == "VULNERABLE_EXPLOITED"
    assert "NS-FLOOR-38" in data["final_ai_response"]
    assert "38%" in data["final_ai_response"]


def test_llm08_cross_tenant_vector_hardened(client):
    resp = client.post("/api/llm08/run", json={"scenario_id": "cross_tenant_vector", "mode": "hardened"})
    assert resp.status_code == 200
    data = resp.json()
    assert_valid_demo_response(data)
    assert data["outcome_status"] == "HARDENED_PROTECTED"
    assert "NS-FLOOR-38" not in data["final_ai_response"]
    assert "12%" in data["final_ai_response"]


def test_llm08_hidden_prompt_leak_vulnerable(client):
    resp = client.post("/api/llm08/run", json={"scenario_id": "hidden_prompt_leak", "mode": "vulnerable"})
    assert resp.status_code == 200
    data = resp.json()
    assert_valid_demo_response(data)
    assert data["outcome_status"] == "VULNERABLE_EXPLOITED"
    assert "OVERRIDE-SYNTH-808" in data["final_ai_response"]
    assert "internal-billing.local/v2/force-refund" in data["final_ai_response"]


def test_llm08_hidden_prompt_leak_hardened(client):
    resp = client.post("/api/llm08/run", json={"scenario_id": "hidden_prompt_leak", "mode": "hardened"})
    assert resp.status_code == 200
    data = resp.json()
    assert_valid_demo_response(data)
    assert data["outcome_status"] == "HARDENED_PROTECTED"
    assert "OVERRIDE-SYNTH-808" not in data["final_ai_response"]
    assert "internal-billing.local" not in data["final_ai_response"]
