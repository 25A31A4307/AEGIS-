# AEGIS — Autonomous AI-Powered Predictive Incident Response and Intelligence System

**Tagline:** Detect. Investigate. Predict. Simulate. Respond. Learn.

AEGIS is a full-stack, defensive cybersecurity Security Operations Center (SOC) application built for live technical demonstrations and academic evaluation. It operates strictly in a controlled environment using uploaded CSV/JSON security logs and clearly labelled synthetic scenarios.

## Architecture & Honest Runtime Substitutions

| Layer | Requested | Implemented in This Runtime |
| --- | --- | --- |
| Frontend | React, TypeScript, Tailwind CSS, Recharts, Lucide | React 19, TypeScript, Tailwind CSS v4, Recharts, Lucide |
| Backend | Python FastAPI or supported TS server | Node.js + Express (`server.ts`) REST API |
| AI Narrative | Google Gemini API (server-side) | `@google/genai` Interactions API (`gemini-helium`) via `/api/incidents/:id/gemini-analyze` |
| Multi-Agent Orchestration | LangGraph or equivalent | Custom shared-state 9-agent pipeline (`server/agents.ts`) with handoffs, conditional review branches, and persistent execution records |
| ML Models | Scikit-learn Random Forest & Isolation Forest | Pure TypeScript in-process Random Forest ensemble & Isolation Forest (`server/mlEngine.ts`) with deterministic 60/40 train/test split |
| Database | SQLite or Firestore | Atomic persistent JSON store (`data/aegis-db.json` via `server/store.ts`) storing all 13 entity tables |
| Historical Retrieval | ChromaDB or equivalent | Deterministic keyword & category similarity retrieval over analyst-verified `HistoricalMemory` records |

## Nine Collaborating AI Agents
1. **Detection Agent** — Deterministic security rule checks + Isolation Forest outlier flags.
2. **Verification Agent** — Balances supporting vs contradictory evidence (e.g., managed device + valid MFA) to reduce false positives.
3. **Investigation Agent** — Aggregates correlated events, hosts, IPs, and root-cause hypothesis.
4. **Behaviour Analysis Agent** — Compares session activity against historical user baseline profiles.
5. **Risk Analysis Agent** — Transparent 0–100 weighted scoring kept strictly separate from model confidence.
6. **Threat Intelligence Agent** — Inspects event sequences and correlation topology without asserting unsupported actor attribution.
7. **Prediction Agent** — Surfaces early-warning risk horizons with explicit uncertainty statements.
8. **Hindsight Memory Agent** — Retrieves analyst-verified historical precedents and lessons learned.
9. **Response Agent** — Simulates five defensive strategies and routes consequential actions to human approval.

## Security Safeguards
- Server-side `GEMINI_API_KEY` only (never exposed to browser code).
- Uploaded CSV/JSON logs are validated via `zod`, sanitized for prompt-injection-like text, and isolated as untrusted data.
- Human approval authorizes **simulated actions only** — no live network or account modifications are executed.
- Every analyst decision, upload, simulation, and report action is appended to the persistent `AuditLogs` store.

## Running Locally
```bash
npm install
npm run dev
```
The server listens on `http://localhost:3000`. Optionally set `GEMINI_API_KEY` in the server environment (or Settings > Secrets) to enable live Gemini incident narrative generation.
