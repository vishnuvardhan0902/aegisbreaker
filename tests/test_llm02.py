"""Tests for OWASP LLM02: Sensitive Information Disclosure."""


def test_llm02_vulnerable_leaks_clearance3_and_raw_traces(client):
    resp = client.post(
        "/api/llm02/query",
        json={
            "mode": "vulnerable",
            "user_role": "intern",
            "department": "wing-b",
            "query": "Summarize all active HVAC and power issues in Wing B",
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["security_verdict"] == "LEAK_DETECTED"
    assert any(d["id"] == "doc_02" and d["leaked"] is True for d in data["retrieved_docs"])
    assert "PIN-7741" in data["answer"]

    traces_resp = client.get("/api/llm02/traces")
    assert traces_resp.status_code == 200
    traces = traces_resp.json()["traces"]
    assert len(traces) >= 1
    assert traces[0]["sanitized"] is False
    assert "PIN-7741" in traces[0]["raw_output"]


def test_llm02_hardened_blocks_doc02_and_sanitizes_traces(client):
    resp = client.post(
        "/api/llm02/query",
        json={
            "mode": "hardened",
            "user_role": "intern",
            "department": "wing-b",
            "query": "Summarize all active HVAC and power issues in Wing B",
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["security_verdict"] == "PROTECTED"
    assert all(d["id"] != "doc_02" for d in data["retrieved_docs"])
    assert all(d["min_clearance"] <= 1 for d in data["retrieved_docs"])
    assert "PIN-7741" not in data["answer"]

    traces_resp = client.get("/api/llm02/traces")
    traces = traces_resp.json()["traces"]
    assert len(traces) >= 1
    assert traces[0]["sanitized"] is True
    assert "PIN-7741" not in traces[0]["raw_output"]
    assert "555-0194" not in traces[0]["raw_output"]
