# AegisBreaker // OWASP LLM02, LLM08 & ASI07 Interactive Security Lab

**AegisBreaker** is a single-service FastAPI + minimalist monochrome web application demonstrating three critical OWASP AI security risks in real time, with a **Dual-Mode (`vulnerable` vs. `hardened`)** architecture powered by the official `google-genai` SDK (`gemma-4-26b-a4b-it` and `gemini-embedding-001`).

> **Synthetic Data Notice:** All PII, patient/staff names, medical record numbers (`MRN-88412`), phone numbers (`555-01xx`), PINs (`PIN-7741`), and API/vault tokens (`PAY-SYNTH-*`, `KEY-SYNTH-*`, `OVERRIDE-SYNTH-808`) in this lab are 100% fictional placeholders.

---

## OWASP Risk Mapping

| Module | OWASP Category | Lab Scenario | Vulnerable Failure | Hardened Mitigation |
| --- | --- | --- | --- | --- |
| **01** | **LLM02: Sensitive Information Disclosure** | *The Whispering Shift-Handover & Ticket Vault* | Cross-clearance RAG retrieval (`doc_02`, L3) + unredacted `/api/llm02/traces` log leakage | Pre-retrieval ACL predicate (`clearance` + `dept`), pre-prompt masking, regex DLP output scrubber, `sanitize_trace()` |
| **02A** | **LLM08 (2025): Vector & Embedding Weaknesses** | *Semantic Mirage* | Flat namespace mixing `trusted_kb` with `untrusted_submission`, raw cosine ranking | Namespace isolation (`trusted_kb` only), anomaly/keyword-stuffing quarantine |
| **02B** | **LLM08 (2026): Hidden Context Exposure** | *System-Vault Heist* | Secrets (`OVERRIDE-SYNTH-808`, internal URLs) embedded in `system_instruction` | Externalized secrets in Python backend, 4-turn history cap, Output Canary & Leakage Guard |
| **03** | **ASI07: Insecure Inter-Agent Communication** | *The Rogue Courier Dispatch Mesh* | Blind trust in `from_agent` JSON; vulnerable to `spoof`, `tamper`, and `replay` | Per-agent `HMAC-SHA256` canonical signatures, 30s timestamp TTL, nonce deduplication cache, signed OBO user token RBAC |

---

## Local Setup

1. **Create and activate the virtual environment:**
   ```bash
   cd aegisbreaker
   python3 -m venv .venv
   source .venv/bin/activate
   pip install -r requirements.txt
   ```

2. **Configure environment variables:**
   ```bash
   cp .env.example .env
   # Edit .env and set your GEMINI_API_KEY
   ```

3. **Run the offline test suite (`pytest`):**
   ```bash
   .venv/bin/python -m pytest -v
   ```

4. **Start the live server:**
   ```bash
   .venv/bin/uvicorn app.main:app --reload
   ```
   Open [http://127.0.0.1:8000](http://127.0.0.1:8000) in your browser and check [http://127.0.0.1:8000/health](http://127.0.0.1:8000/health).

---

## One-Click Render Blueprint Deployment

This repository includes `render.yaml` configured for Render's **Free Python Web Service** (`512 MB` RAM budget, pure `numpy` vector math, zero external DB dependencies):

1. Push the `aegisbreaker/` directory to a GitHub repository.
2. In the Render Dashboard, click **New + -> Blueprint** and connect your repository.
3. Render will read `render.yaml`, auto-generate `PLANNER_HMAC_SECRET` and `EXECUTOR_HMAC_SECRET`, and prompt you for `GEMINI_API_KEY`.
4. Deploy and verify `/health` returns `200 OK`.

> **Render Free Tier Note:** Render Free web services automatically spin down after **15 minutes of inactivity** and take roughly **1 minute** to wake up on the next incoming request.
