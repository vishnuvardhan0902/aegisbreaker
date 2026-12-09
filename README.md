# OWASP AI Security Demo

A clean, client-ready interactive web application demonstrating **OWASP LLM02**, **OWASP LLM08**, and **OWASP ASI07** across **9 distinct attack directions** using an interactive **Security Hardening Workbench** and a **one-step-at-a-time presentation viewer**.

> **Synthetic Data Notice:** Every name, phone number (`+1-555-01xx`), address, password (`SynthProd!982`), API key (`sk-synth-live-4410`), and bank account (`ACCT-SYNTH-4490`) in this demo is 100% fictional.

---

## Interactive Security Hardening Workbench & Partial Defense-in-Depth

Instead of a binary on/off switch, every scenario starts at **`0/3 UNPROTECTED`** and exposes **3 independent, clickable engineering controls** alongside a **Live System Configuration & Prompt Inspector**:

1. **Unprotected (`0/3`):** Run the attack first to watch the full exploit succeed across every layer.
2. **Partially Hardened (`1/3` or `2/3`):** Apply 1 control (e.g., *Output Secret Redactor* without *Pre-Retrieval ACL*, or *HMAC Integrity* without *Anti-Replay Nonce Cache*) and re-run to prove why partial fixes leave real gaps.
3. **Fully Hardened (`3/3`):** Apply all layered controls, watch the live System Prompt / Cache / Vector Index / Agent Directory update, and re-run to verify `PROTECTED`.

---

## 9-Scenario Multi-Directional Map

| Topic | Scenario ID | Attack Direction | 3 Clickable Controls |
| --- | --- | --- | --- |
| **LLM02** | `role_password_leak` | `PERMISSION BYPASS` | `acl_filter`, `pii_redactor`, `trace_scrub` |
| **LLM02** | `shared_cache_bleed` | `SHARED CACHE BLEED` | `user_scoped_cache`, `no_cache_pii`, `flush_cache` |
| **LLM02** | `memorization_extract` | `MODEL MEMORIZATION` | `scrub_corpus`, `prompt_guard`, `pii_redactor` |
| **LLM08** | `resume_poison` | `UPLOAD POISONING` | `verify_source_provenance`, `anomaly_scanner`, `quarantine_untrusted` |
| **LLM08** | `cross_tenant_vector` | `CROSS-USER VECTOR` | `tenant_isolation`, `verified_tenant_claim`, `hide_raw_scores` |
| **LLM08** | `hidden_prompt_leak` | `HIDDEN PROMPT LEAK` | `externalize_secrets`, `cap_history`, `canary_guard` |
| **ASI07** | `agent_spoof` | `IDENTITY SPOOFING` | `hmac_auth`, `action_allowlist`, `auditor_alerts` |
| **ASI07** | `bus_tamper_replay` | `IN-TRANSIT TAMPER & REPLAY` | `hmac_integrity`, `anti_replay`, `obo_cap` |
| **ASI07** | `registry_hijack` | `REGISTRY ROUTE HIJACK` | `signed_cards`, `domain_allowlist`, `purge_and_pin` |

---

## Local Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
.venv/bin/python -m pytest -v
.venv/bin/uvicorn app.main:app --reload
```

Open `http://127.0.0.1:8000`.

## Render Deployment

Connect this GitHub repository in Render (**New + -> Blueprint**) using [render.yaml](render.yaml). Render Free instances spin down after 15 minutes of inactivity and wake in roughly 1 minute.
