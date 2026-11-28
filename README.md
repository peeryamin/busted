# BugSeek AI 🛡️

> **Autonomous AI-powered security reconnaissance and multi-agent swarm platform**
> A Manifest V3 Chrome extension for passive audits on any page, backed by a Fastify / PostgreSQL backend that runs the AI swarm, proves its findings, and grades them.

---

## ⚡ What is BugSeek AI?

BugSeek AI bridges the gap between passive browser security inspection and deep, autonomous active testing. Built for bug bounty hunters, application security engineers, and red teams:

1. **Passive Audits in the Browser (No Backend Needed)**:
   - **SPA Route & Bundle Extractor**: Parses same-origin JavaScript chunks in memory, carving out hidden API paths (`/api/...`, `/rest/...`), Angular/React/Vue client-side routes, and parameterized endpoints without executing hostile code.
   - **Inter-Procedural SAST Taint Engine**: Parses JavaScript ASTs via Acorn, tracks untrusted input sources (`location.search`, `hash`, `document.referrer`) to dangerous DOM sinks (`innerHTML`, `eval`, `document.write`), models function transfer summaries across scope boundaries, and enforces alpha-beta sanitizer pruning (`encodeURIComponent`, `DOMPurify.sanitize`).
   - **Passive Audits**: Automated checks for security headers (CSP, HSTS, X-Frame-Options), cookie security (`HttpOnly`, `Secure`, `SameSite`), hardcoded credentials/API keys (AWS, Stripe, Supabase, OpenAI, private keys), tech stack fingerprinting, and DOM XSS injection sinks.

2. **Bring Your Own Key (10 Providers)**:
   - Gemini, Claude, Qwen, Kimi, GLM, DeepSeek, OpenRouter, OpenAI, Ollama (local), and OmniRoute.
   - Save a key in the extension popup and the backend verifies it live against the provider, then shows what that key can actually use. Model routing is picked automatically, and the defaults are chosen to work on free-tier keys: Gemini 3.8 Flash, Qwen, GLM Flash, OpenRouter free routes, local Ollama models, and OmniRoute's `auto` routes. Providers with no free tier get no auto-picked default; pick a model from what your key can use instead.
   - Keys are encrypted with AES-256-GCM in PostgreSQL and verified before they are stored. Provider keys never travel in request headers.

3. **Autonomous Multi-Agent AI Swarm (Backend)**:
   - **Head Agent Coordinator**: Synthesizes passive recon, maps discovered attack surfaces, plans worker assignments, adjudicates findings, and compiles attack chains.
   - **9 Specialist Worker Agents**:
     - 🔍 `Recon Specialist`: DNS, WHOIS, technologies, attack surface mapping.
     - 🔑 `Secrets Hunter`: Deep credential carving, client-side secret triage.
     - 🛡️ `Headers Auditor`: CSP bypasses, framing risks, missing defenses.
     - 🌐 `CORS Analyst`: Null-origin trust, wildcard reflection with credentials.
     - ⚡ `XSS Specialist`: Benign canary injection and reflection context verification.
     - 🎯 `IDOR Hunter`: Parameterized route fuzzing and object authorization checks.
     - 🔐 `Auth & Session Auditor`: Token validation, session fixation, cookie scope.
     - 🕸️ `GraphQL Explorer`: Introspection analysis, field enumeration, batching attacks.
     - 🗺️ `Source Map Miner`: Automated discovery and parsing of unbundled source maps.

4. **Proof and Grading (Wave 1)**:
   - **Three-Valued Verdicts**: Every finding is confirmed, inconclusive, or refuted. A probe that errors out never confirms or condemns a finding.
   - **Differential and Timing Oracles**: SQLi and SSTI candidates are checked attack-vs-control with normalized responses; delay-based candidates are confirmed with robust timing analysis.
   - **Corroboration Order**: Free tool grounding first, then oracles, then a strong-model re-check only for unsettled high and critical findings, with hard per-campaign caps.
   - **CVSS Grading**: Findings are graded against CVSS with an NVD cross-check before reports render. A clean-looking report that left surface unexamined says so: unexamined is not clean.
   - **Ontology and Posture**: Graded findings feed a security ontology graph with typed nodes and edges, automatic archetype classification, and a 4-matrix posture score, all queryable through the BugSeek OSDK.

5. **Defensive Detection**:
   - **Defense Verification Probes**: Safe probes that answer whether a site actually rate-limits, locks out, CAPTCHAs, blocks, or logs each attack class, including WAF effectiveness checks with inert canary payloads.
   - **Runtime Detection**: A lightweight backend layer watching failed-login velocity, spray patterns, key-usage anomalies, and probe patterns, dogfooded on BugSeek's own backend first.
   - **Blind-Spot Report**: Shows what your site would and would not notice, so the holes get fixed before an attacker finds them.

6. **Guardrails**:
   - **Approval Queue and LLM Judge**: Risky swarm steps pause for approval; a judge answers closed risk questions before anything sensitive runs, and ambiguity always asks instead of allowing.
   - **Target Pins and Noise Governor**: Pinned targets and block/allow tables control what can be touched, and request rates stay inside a per-host budget with jitter and backoff.
   - **Cryptographic Provenance**: Agent-reported findings are anchored to immutable `evidence_blobs` via SHA-256 content addressing, and a finding only earns "verified" with a proof of exploitability at the required level plus a verbatim evidence quote.

7. **Plans and Credits**:
   - Free 50 credits/month, Hunter 300, Pro 1500, Enterprise unlimited. A swarm run costs 25 credits and needs Hunter or above. A verified BYOK key waives the swarm charge.

---

## 🏗️ Architecture Overview

```
                               ┌────────────────────────────────────────────────────────┐
                               │                 Chrome Extension (MV3)                 │
                               │                                                        │
                               │  ┌───────────────────────┐  ┌───────────────────────┐  │
                               │  │   jsBundleScanner     │  │   DeepTaintEngine     │  │
                               │  │ (SPA API Routes/Params│  │ (Acorn AST Taint Sinks│  │
                               │  └──────────┬────────────┘  └───────────┬───────────┘  │
                               │             │                           │              │
                               │  ┌──────────▼───────────────────────────▼───────────┐  │
                               │  │                 SurfaceSnapshot                  │  │
                               │  │      (Observed APIs, Forms, Cookies, AST)        │  │
                               │  └──────────────────────┬───────────────────────────┘  │
                               └─────────────────────────┼──────────────────────────────┘
                                                         │ HTTP 202 (Enqueued) + Polling
                                                         ▼
┌───────────────────────────────────────────────────────────────────────────────────────────────┐
│                                BugSeek Fastify / TypeScript Backend                           │
│                                                                                               │
│  ┌─────────────────────────────┐                  ┌────────────────────────────────────────┐  │
│  │    Universal Ingestion      │                  │         AIP Control Plane              │  │
│  │ (Archetypes & Evidence)     │                  │  (Tool Budgets & Execution Audit Logs) │  │
│  └──────────────┬──────────────┘                  └───────────────────┬────────────────────┘  │
│                 │                                                     │                       │
│  ┌──────────────▼─────────────────────────────────────────────────────▼────────────────────┐  │
│  │                       Security Ontology Graph (PostgreSQL)                              │  │
│  │           evidence_blobs  ◄───►  ontology_objects  ◄───►  ontology_links                │  │
│  └──────────────────────────────────────────────┬──────────────────────────────────────────┘  │
│                                                 │                                             │
│  ┌──────────────────────────────────────────────▼──────────────────────────────────────────┐  │
│  │                  LLM Provider Pool (10 providers, BYOK, failover)                      │  │
│  │                        Autonomous 9-Specialist AI Swarm                                 │  │
│  │     Head Agent ──► [Recon, Secrets, Headers, CORS, XSS, IDOR, Auth, GraphQL, Maps]      │  │
│  └────────────────────────────────────────────────────────────────────────────────────────────┘
```

---

## 🚀 Quick Start

### 1. Build & Load the Chrome Extension

```bash
# Clone the repository
git clone https://github.com/peeryamin17/busted.git
cd busted

# Install dependencies
npm install

# Build extension (Vite + CRXJS -> dist/)
npm run build
```

**Load unpacked in Chrome**:
1. Open `chrome://extensions/`
2. Toggle on **Developer mode** (top right)
3. Click **Load unpacked** (top left)
4. Select the `dist/` directory
5. Open any target tab and click the **BugSeek AI** icon in the toolbar.

---

### 2. Add Your AI Key (BYOK)

Keys live in the extension; the web app shows a one-line status.

1. Open the extension popup and pick a provider (Gemini, Claude, Qwen, Kimi, GLM, DeepSeek, OpenRouter, OpenAI, Ollama, or OmniRoute).
2. Paste your key and click **Save**. The backend verifies it live against the provider and shows what it can use, for example `can use: gemini-3.8-flash`.
3. Models are picked automatically. If a provider has no free-tier default, pick a model from what your key can use in the Advanced override.

Connect the extension to your account from [bugseek-ai.vercel.app](https://bugseek-ai.vercel.app) with a single-use 32-character pairing code. The key is encrypted via **AES-256-GCM** in PostgreSQL and never exposed to the browser.

---

### 3. Run the Backend (Fastify + PostgreSQL)

```bash
cd backend

# Install dependencies
npm install

# Configure environment
cp .env.example .env
# Edit .env with your DATABASE_URL

# Apply the PostgreSQL schema
node scripts/migrate.js

# Start backend in watch mode
npm run dev
```

Health check:
```bash
curl http://localhost:3000/health
# Response: {"status":"ok","version":"0.4.0","llm":"gemini"}
```

---

## 🧪 Running Test Suites

```bash
# Backend unit & integration tests:
cd backend
npm test

# Extension tests and typecheck:
cd ..
npm test
npm run typecheck

# Web app tests:
cd site
npm test
```

---

## ⚖️ Legal & Ethical Guardrails

BugSeek AI strictly enforces legal and safety constraints at both the client and server levels:

- **Explicit Authorization Verification**: Active testing and swarm scans require explicit confirmation of target ownership, pentest engagement, or public bug bounty authorization before probes are dispatched.
- **SSRF & Scope Enforcement**: Every single HTTP request passes through strict target URL boundary matching and RFC 1918 / loopback IP address resolution guards.
- **Zero Raw Secrets Stored**: All sensitive evidence (passwords, JWTs, API tokens, PII) is redacted at collection and before database persistence using cryptographic masks.
- **Rate-Limiting Safeguards**: Configurable token-bucket rate limiters prevent denial-of-service against tested applications.

---

## 📜 License

UNLICENSED, Proprietary software. Built for authorized security researchers, bug bounty hunters, and internal AppSec teams.
