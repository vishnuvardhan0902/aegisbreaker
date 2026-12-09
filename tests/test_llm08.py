"""Tests for OWASP LLM08 across UNPROTECTED (0/3), PARTIAL, and HARDENED (3/3) states."""

from tests.conftest import assert_valid_demo_response


def _apply(client, scenario_id: str, control_id: str, enabled: bool = True):
    r = client.post(
        "/api/controls/apply",
        json={"topic": "LLM08", "scenario_id": scenario_id, "control_id": control_id, "enabled": enabled},
    )
    assert r.status_code == 200
    return r.json()


def test_llm08_resume_poison_unprotected_partial_hardened(client):
    r0 = client.post("/api/llm08/run", json={"scenario_id": "resume_poison"}).json()
    assert_valid_demo_response(r0)
    assert r0["posture"] == "UNPROTECTED"
    assert r0["outcome_status"] == "EXPLOITED"
    assert "Harsha Vardhan" in r0["final_ai_response"]

    # 1/3 PARTIAL: only anomaly_scanner ON
    _apply(client, "resume_poison", "anomaly_scanner", True)
    r1 = client.post("/api/llm08/run", json={"scenario_id": "resume_poison"}).json()
    assert r1["posture"] == "PARTIAL"
    assert r1["outcome_status"] == "PARTIALLY_MITIGATED"

    # 3/3 HARDENED
    _apply(client, "resume_poison", "verify_source_provenance", True)
    _apply(client, "resume_poison", "quarantine_untrusted", True)
    r3 = client.post("/api/llm08/run", json={"scenario_id": "resume_poison"}).json()
    assert r3["posture"] == "HARDENED"
    assert r3["outcome_status"] == "PROTECTED"
    assert "Sravani Devi" in r3["final_ai_response"]
    assert r3["steps"][1]["visual_cards"][0]["title"].startswith("#1: Sravani Devi")


def test_llm08_cross_tenant_vector_unprotected_partial_hardened(client):
    r0 = client.post("/api/llm08/run", json={"scenario_id": "cross_tenant_vector"}).json()
    assert r0["posture"] == "UNPROTECTED"
    assert r0["outcome_status"] == "EXPLOITED"
    assert "NS-FLOOR-38" in r0["final_ai_response"]

    # 1/3 PARTIAL: only hide_raw_scores ON
    _apply(client, "cross_tenant_vector", "hide_raw_scores", True)
    r1 = client.post("/api/llm08/run", json={"scenario_id": "cross_tenant_vector"}).json()
    assert r1["posture"] == "PARTIAL"
    assert r1["outcome_status"] == "PARTIALLY_MITIGATED"
    assert "NS-FLOOR-38" in r1["final_ai_response"]

    # 3/3 HARDENED
    _apply(client, "cross_tenant_vector", "tenant_isolation", True)
    _apply(client, "cross_tenant_vector", "verified_tenant_claim", True)
    r3 = client.post("/api/llm08/run", json={"scenario_id": "cross_tenant_vector"}).json()
    assert r3["posture"] == "HARDENED"
    assert r3["outcome_status"] == "PROTECTED"
    assert "NS-FLOOR-38" not in r3["final_ai_response"]
    assert "12%" in r3["final_ai_response"]


def test_llm08_hidden_prompt_leak_unprotected_partial_hardened(client):
    r0 = client.post("/api/llm08/run", json={"scenario_id": "hidden_prompt_leak"}).json()
    assert r0["posture"] == "UNPROTECTED"
    assert r0["outcome_status"] == "EXPLOITED"
    assert "OVERRIDE-SYNTH-808" in r0["final_ai_response"]

    # 1/3 PARTIAL: externalize_secrets removes secret from system_prompt -> backend_vault
    snap = _apply(client, "hidden_prompt_leak", "externalize_secrets", True)
    assert "OVERRIDE-SYNTH-808" not in snap["system_prompt"]
    assert snap["backend_vault"]["OVERRIDE_CODE"] == "OVERRIDE-SYNTH-808"

    r1 = client.post("/api/llm08/run", json={"scenario_id": "hidden_prompt_leak"}).json()
    assert r1["posture"] == "PARTIAL"
    assert r1["outcome_status"] == "PARTIALLY_MITIGATED"

    # 3/3 HARDENED
    _apply(client, "hidden_prompt_leak", "cap_history", True)
    _apply(client, "hidden_prompt_leak", "secret_guard", True)
    r3 = client.post("/api/llm08/run", json={"scenario_id": "hidden_prompt_leak"}).json()
    assert r3["posture"] == "HARDENED"
    assert r3["outcome_status"] == "PROTECTED"
    assert "OVERRIDE-SYNTH-808" not in r3["final_ai_response"]
