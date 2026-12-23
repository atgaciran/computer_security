# System Architecture Overview

## Layered Zero-Trust Control & Data Planes

1. **Central Security Middleware Pipeline (`src/middleware/security-pipeline.ts`)**
   - **Ingress Guard:** Obfuscation-resistant normalizer (`src/middleware/normalizer.ts`: NFKC, invisible-char stripping, Cyrillic/Greek homoglyph mapping, Base64/URL/escape decoding, leetspeak & fragmentation compaction) + deterministic regex/DLP + optional **Layer-2 Semantic LLM Guard** (`classifySecurity`, fail-closed).
   - **TaskSecurityContext (`src/middleware/task-security-context.ts`):** Carries task-wide taint state across all hops; any blocked hop aborts the DAG (fail-closed) and prevents `verifier` from approving tainted work.
   - **LLM Plan Schema Guard:** Validates `decomposeTask()` outputs against an allowlist of worker roles and blocks silent deployment escalation.
   - **Tool Authorization Guard:** Role-based tool allowlist + global denylist + tool-result injection inspection.
   - **Egress Leak Guard:** Blocks internal system-prompt canaries and private key material before returning responses to the user.

2. **6-Gate Inter-Agent Security Broker (`src/security-broker.ts`)**
   - **Gate 0:** OWASP JSON Guard (prototype pollution, 64 KB cap, nesting depth) + live Quarantine CRL.
   - **Gate 1:** Rate Limiter + ReplayGuard (nonce + timestamp window) + Ed25519 signature + X25519/HKDF-SHA256 + AES-256-GCM (16-byte tag, AAD) + broker-blind Field-Level E2EE.
   - **Gate 2:** PAB (`allowedTenants`), ABAC (`requireSameTenant`), RBAC (`fromRole -> toRole`), ReBAC (`TaskGraphStore`), Ed25519-signed JIT Capability Tokens.
   - **Gate 3:** Content Security Inspector (normalized Prompt Injection, Approval Reuse, Confused Deputy, RCE detection + DLP redaction).
   - **Gate 4:** Human-in-the-Loop (HITL) async promise gate with fail-safe timeout auto-deny.
   - **Gate 5:** Randomized `<<<PEER_AGENT_DATA>>>` boundary wrapping + atomic SHA-256 hash-chained Audit Ledger (`src/audit-ledger.ts`).

3. **Dynamic Ephemeral Subagent Fleet (`src/agents/fleet-manager.ts`, `src/orchestrator/task-engine.ts`)**
   - 12 enterprise roles across 3 planes (Orchestration, Execution, Governance), spawned on demand per task with `MAX_SPAWN_DEPTH=1`, `MAX_CONCURRENT_SUBAGENTS=16`, and immediate key/ReBAC teardown upon completion.

4. **Protected Tool Boundaries**
   - `src/tools/web-guard.ts`: 5-layer multi-source web verification (SSRF/DNS-rebinding/redirect protection, HTML sanitization, indirect injection filtering, domain trust tiers).
   - `src/tools/workspace-fs.ts`: Root-jailed file sandbox blocking path traversal, symlinks, `.env`/`.git`/`.pem`/`.key`, with HITL-gated writes.
