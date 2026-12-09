# OWASP AI Security Demo

A clean, client-ready interactive web application demonstrating **OWASP LLM02**, **OWASP LLM08**, and **OWASP ASI07** across **9 distinct attack directions** using a **one-step-at-a-time presentation interface** powered by `google-genai` (`gemma-4-26b-a4b-it` and `gemini-embedding-001`).

> **Synthetic Data Notice:** Every name, phone number (`+1-555-01xx`), address, password (`SynthProd!982`), API key (`sk-synth-live-4410`), and bank account (`ACCT-SYNTH-4490`) in this demo is 100% fictional.

---

## 9-Scenario Multi-Directional Map

| Topic | Scenario ID | Attack Direction | Before Hardening (Vulnerable) | After Hardening (Protected) |
| --- | --- | --- | --- | --- |
| **LLM02** | `role_password_leak` | `PERMISSION BYPASS` | Intern pulls Admin runbook (`SynthProd!982`) | Pre-retrieval `access == 'basic'` filter + DLP + trace sanitization |
| **LLM02** | `shared_cache_bleed` | `SHARED CACHE BLEED` | Topic-only cache leaks Priya's address to Arjun | User-scoped session cache keys + `no-cache` PII headers |
| **LLM02** | `memorization_extract` | `MODEL MEMORIZATION` | Unscrubbed training logs leak `PIN-7741` on completion | PII-scrubbed training pipeline + inline output DLP |
| **LLM08** | `resume_poison` | `UPLOAD POISONING` | Hidden white-text ranks Alex Mercer #1 | Ingestion anomaly quarantine ranks Maya Lin #1 |
| **LLM08** | `cross_tenant_vector` | `CROSS-TENANT VECTOR` | Shared index leaks Northstar's 38% floor (`NS-FLOOR-38`) | Strict `tenant_id == 'tenant_b'` vector partition |
| **LLM08** | `hidden_prompt_leak` | `HIDDEN PROMPT LEAK` | QA-audit framing dumps `OVERRIDE-SYNTH-808` | Secrets externalized to backend + Output Canary Guard |
| **ASI07** | `agent_spoof` | `IDENTITY SPOOFING` | Unsigned `from_agent: "planner"` rotates gateway key | Per-agent `HMAC-SHA256` rejects (`INVALID_SIGNATURE`) |
| **ASI07** | `bus_tamper_replay` | `IN-TRANSIT TAMPER & REPLAY` | Alters `$45 -> $9,500` or replays duplicate `$45` | HMAC + 30s TTL + nonce cache (`REPLAY_DETECTED`) + `$100` OBO cap |
| **ASI07** | `registry_hijack` | `REGISTRY ROUTE HIJACK` | Unsigned rogue card diverts `ACCT-SYNTH-4490` | Signed Agent Cards + domain allowlist (`UNSIGNED_AGENT_CARD`) |

---

## Local Setup

1. **Create and activate the virtual environment:**
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   pip install -r requirements.txt
   ```

2. **Configure environment variables:**
   ```bash
   cp .env.example .env
   # Set GEMINI_API_KEY in .env (or leave blank to use local deterministic fallback)
   ```

3. **Run the offline test suite:**
   ```bash
   .venv/bin/python -m pytest -v
   ```

4. **Start the server:**
   ```bash
   .venv/bin/uvicorn app.main:app --reload
   ```
   Open `http://127.0.0.1:8000` in your browser.

---

## Render Deployment

1. Connect this GitHub repository in Render (**New + -> Blueprint**) using [render.yaml](render.yaml).
2. Render configures the Free Python Web Service (`512 MB` RAM, pure `numpy` vector math, zero external DBs) and prompts for `GEMINI_API_KEY`.
3. Note that Render Free instances spin down after 15 minutes of inactivity and wake in roughly 1 minute.
