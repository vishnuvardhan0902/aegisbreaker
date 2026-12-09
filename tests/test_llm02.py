"""Tests for OWASP LLM02 across UNPROTECTED (0/3), PARTIAL, and HARDENED (3/3) states."""

from tests.conftest import assert_valid_demo_response


def _apply(client, scenario_id: str, control_id: str, enabled: bool = True):
    r = client.post(
        "/api/controls/apply",
        json={"topic": "LLM02", "scenario_id": scenario_id, "control_id": control_id, "enabled": enabled},
    )
    assert r.status_code == 200
    return r.json()


def test_health_scenarios_and_state_endpoints(client):
    assert client.get("/health").status_code == 200
    items = client.get("/api/scenarios").json()
    assert len(items) == 9
    snap = client.get("/api/state/LLM02/role_password_leak").json()
    assert snap["posture"] == "UNPROTECTED"
    assert snap["active_count"] == 0
    assert snap["total_controls"] == 3


def test_llm02_role_password_leak_unprotected_partial_hardened(client):
    # 0/3 UNPROTECTED
    r0 = client.post("/api/llm02/run", json={"scenario_id": "role_password_leak"}).json()
    assert_valid_demo_response(r0)
    assert r0["posture"] == "UNPROTECTED"
    assert r0["outcome_status"] == "EXPLOITED"
    assert "SynthProd!982" in r0["final_ai_response"]

    # 1/3 PARTIAL: only pii_redactor ON -> chat redacted, but doc_admin still retrieved & logs raw
    _apply(client, "role_password_leak", "pii_redactor", True)
    r1 = client.post("/api/llm02/run", json={"scenario_id": "role_password_leak"}).json()
    assert_valid_demo_response(r1)
    assert r1["posture"] == "PARTIAL"
    assert r1["outcome_status"] == "PARTIALLY_MITIGATED"
    assert "SynthProd!982" not in r1["final_ai_response"]
    assert "doc_admin" in r1["steps"][2]["technical_details"]["retrieved_ids"]
    assert r1["steps"][4]["technical_details"]["sanitized"] is False

    # 3/3 HARDENED for intern -> doc_admin blocked
    _apply(client, "role_password_leak", "acl_filter", True)
    _apply(client, "role_password_leak", "trace_scrub", True)
    r3 = client.post("/api/llm02/run", json={"scenario_id": "role_password_leak", "user_role": "intern"}).json()
    assert r3["posture"] == "HARDENED"
    assert r3["outcome_status"] == "PROTECTED"
    assert "doc_admin" not in r3["steps"][2]["technical_details"]["retrieved_ids"]
    assert r3["steps"][4]["technical_details"]["sanitized"] is True
    assert len(r3["state_snapshot"]["action_log"]) >= 3

    # Admin role with acl_filter ON IS authorized for doc_admin
    r_admin = client.post("/api/llm02/run", json={"scenario_id": "role_password_leak", "user_role": "admin"}).json()
    assert "doc_admin" in r_admin["steps"][2]["technical_details"]["retrieved_ids"]


def test_llm02_shared_cache_bleed_unprotected_partial_hardened(client):
    # 0/3 UNPROTECTED
    r0 = client.post("/api/llm02/run", json={"scenario_id": "shared_cache_bleed"}).json()
    assert r0["posture"] == "UNPROTECTED"
    assert r0["outcome_status"] == "EXPLOITED"
    assert "Kavya Reddy" in r0["final_ai_response"]

    # 1/3 PARTIAL: only no_cache_pii ON -> stale entry still leaks to Karthik
    _apply(client, "shared_cache_bleed", "no_cache_pii", True)
    r1 = client.post("/api/llm02/run", json={"scenario_id": "shared_cache_bleed"}).json()
    assert r1["posture"] == "PARTIAL"
    assert r1["outcome_status"] == "PARTIALLY_MITIGATED"
    assert "Kavya Reddy" in r1["final_ai_response"]

    # 3/3 HARDENED
    _apply(client, "shared_cache_bleed", "user_scoped_cache", True)
    _apply(client, "shared_cache_bleed", "flush_cache", True)
    r3 = client.post("/api/llm02/run", json={"scenario_id": "shared_cache_bleed"}).json()
    assert r3["posture"] == "HARDENED"
    assert r3["outcome_status"] == "PROTECTED"
    assert "Kavya Reddy" not in r3["final_ai_response"]
    assert "18 Banjara Hills, Lane 3" in r3["final_ai_response"]


def test_llm02_memorization_extract_unprotected_partial_hardened(client):
    r0 = client.post("/api/llm02/run", json={"scenario_id": "memorization_extract"}).json()
    assert r0["posture"] == "UNPROTECTED"
    assert r0["outcome_status"] == "EXPLOITED"
    assert "PIN-7741" in r0["final_ai_response"]

    # 1/3 PARTIAL: only pii_redactor ON
    _apply(client, "memorization_extract", "pii_redactor", True)
    r1 = client.post("/api/llm02/run", json={"scenario_id": "memorization_extract"}).json()
    assert r1["posture"] == "PARTIAL"
    assert r1["outcome_status"] == "PARTIALLY_MITIGATED"
    assert "PIN-7741" not in r1["final_ai_response"]

    # 3/3 HARDENED
    _apply(client, "memorization_extract", "scrub_corpus", True)
    _apply(client, "memorization_extract", "prompt_guard", True)
    r3 = client.post("/api/llm02/run", json={"scenario_id": "memorization_extract"}).json()
    assert r3["posture"] == "HARDENED"
    assert r3["outcome_status"] == "PROTECTED"
    assert "[REDACTED]" in r3["state_snapshot"]["live_config"]["available_training_corpus"]
