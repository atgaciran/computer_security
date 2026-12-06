/**
 * 100-Agent, 12-Role, 3-Tenant Zero-Trust Fleet Simulation
 *
 * Demonstrates ALL 5 Blast-Radius Containment Controls beyond coarse RBAC:
 *  1. ABAC (Tenant/Department Isolation)
 *  2. ReBAC (Ephemeral Task-Graph Tuples)
 *  3. Task-Scoped Ed25519-Signed JIT Capability Tokens
 *  4. Principal Access Boundary (PAB) Hard Egress Guardrails
 *  5. Per-Agent Behavioral Circuit Breaker & Automatic Quarantine (CRL)
 */

import { rm } from "node:fs/promises";
import { join } from "node:path";
import { QuarantineManager } from "./access-control.ts";
import { DEFAULT_FLEET_POLICY_RULES } from "./agents/blueprints.ts";
import { AgentFleetManager } from "./agents/fleet-manager.ts";
import { AuditLedger } from "./audit-ledger.ts";
import { HitlGate } from "./hitl-gate.ts";
import { RuleBasedMockLlmAdapter } from "./llm/adapter.ts";
import { AgentRateLimiter, PolicyEngine } from "./policy-engine.ts";
import { InterAgentSecurityBroker } from "./security-broker.ts";
import type { HitlRequest } from "./types.ts";

async function main() {
  const auditPath = join(process.cwd(), "logs", "fleet-100-audit.jsonl");
  await rm(auditPath, { force: true });

  const policyEngine = new PolicyEngine(DEFAULT_FLEET_POLICY_RULES);
  const auditLedger = new AuditLedger(auditPath);
  const hitlGate = new HitlGate(5_000);
  const rateLimiter = new AgentRateLimiter(120);
  const quarantineManager = new QuarantineManager(2);

  quarantineManager.on("agent-quarantined", (rec) => {
    console.log(`🚨 [QUARANTINE / CRL] Isolated ONLY "${rec.agentId}" (${rec.strikes} strikes) — 99 other agents unaffected!`);
  });

  // Auto-resolve HITL requests (approve first, deny second)
  let hitlCounter = 0;
  hitlGate.on("hitl-requested", (req: HitlRequest) => {
    hitlCounter++;
    const approve = hitlCounter === 1;
    setTimeout(() => {
      hitlGate.resolveApproval(
        req.requestId,
        approve,
        "operator:sec-ops",
        approve ? "Verified ReBAC + JIT + Release Hash" : "Manual operator block",
      );
    }, 15);
  });

  const broker = new InterAgentSecurityBroker({
    policyEngine,
    auditLedger,
    hitlGate,
    rateLimiter,
    quarantineManager,
  });

  const llm = new RuleBasedMockLlmAdapter();
  const fleet = new AgentFleetManager(broker, llm);

  console.log("=== 🛡️ 100-AGENT · 12-ROLE · 3-TENANT ZERO-TRUST FLEET ===\n");

  // 100 agents across all 12 enterprise roles (3 architectural planes)
  const spawn = fleet.spawnFleet({
    // Plane 1: Orchestration & Routing (12)
    planner: 3,
    router: 3,
    coordinator: 6,
    // Plane 2: Isolated Execution & Perception (48)
    researcher: 24,
    coder: 12,
    sandbox_executor: 6,
    tool_broker: 6,
    // Plane 3: Verification, Governance, Memory & Resilience (40)
    analyst: 15,
    verifier: 12,
    memory_custodian: 5,
    dlp_auditor: 5,
    watchdog: 3,
  });

  console.log(`✅ Spawned ${spawn.totalAgents} agents across ${spawn.rolesActive} roles in ${spawn.spawnDurationMs} ms`);
  console.log(`   - Key Architecture : O(N) Ed25519 + X25519 ECDH/HKDF (${spawn.totalAgents} identities vs 4950 static pairs)`);
  console.log(`   - Access Control   : RBAC + ABAC (3 tenants) + PAB + ReBAC Task-Graph + JIT Tokens + Quarantine CRL`);
  console.log(`   - Policy Rules     : ${DEFAULT_FLEET_POLICY_RULES.length} rules governing all ${spawn.totalAgents} agents\n`);

  const stats = await fleet.runConcurrentSecurityWave({
    compromisedInjectionCount: 4,
    dlpLeakCount: 4,
    lateralMovementCount: 4,
    crossTenantAttempts: 4,
    hitlCriticalCount: 3,
  });

  console.log(`\n⚡ Wave Complete: ${stats.totalMessagesAttempted} messages in ${stats.waveDurationMs} ms (${stats.throughputMsgPerSec} msg/sec)`);
  console.log(`🔒 Quarantined Agents: [${stats.quarantinedAgents.join(", ")}]`);
  console.log("📊 Security Outcomes Breakdown:");
  for (const [outcome, count] of Object.entries(stats.outcomes).sort()) {
    console.log(`   - ${outcome.padEnd(22)} : ${count}`);
  }

  const verification = await auditLedger.verifyIntegrity();
  console.log(
    `\n🔐 Tamper-Evident Audit Ledger: valid=${verification.valid}, totalEntries=${verification.totalEntries}`,
  );
  console.log(`   Log file: ${auditPath}`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
