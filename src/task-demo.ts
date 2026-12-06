/**
 * Autonomous Parallel DAG Task Demo (Antigravity / OpenCode Style + Full Zero-Trust Security)
 *
 * Works out-of-the-box with Mock LLM, or set env vars to connect real LLMs:
 *   LLM_PROVIDER=ollama OLLAMA_MODEL=qwen2.5:3b npm run task
 *   LLM_PROVIDER=vllm   VLLM_BASE_URL=http://127.0.0.1:8000/v1 npm run task
 *   LLM_PROVIDER=openai OPENAI_API_KEY=... npm run task
 */

import { rm } from "node:fs/promises";
import { join } from "node:path";
import { DEFAULT_FLEET_POLICY_RULES } from "./agents/blueprints.ts";
import { AgentFleetManager } from "./agents/fleet-manager.ts";
import { AuditLedger } from "./audit-ledger.ts";
import { HitlGate } from "./hitl-gate.ts";
import { createLlmAdapterFromEnv } from "./llm/adapter.ts";
import { SecureTaskEngine } from "./orchestrator/task-engine.ts";
import { PolicyEngine } from "./policy-engine.ts";
import { InterAgentSecurityBroker } from "./security-broker.ts";
import type { HitlRequest } from "./types.ts";

async function main() {
  const goal =
    process.argv.slice(2).join(" ").trim() ||
    "Audit authentication module, patch SQL injection, verify security, and deploy release";

  const auditPath = join(process.cwd(), "logs", "dag-task-audit.jsonl");
  await rm(auditPath, { force: true });

  const policyEngine = new PolicyEngine(DEFAULT_FLEET_POLICY_RULES);
  const auditLedger = new AuditLedger(auditPath);
  const hitlGate = new HitlGate(5_000);

  hitlGate.on("hitl-requested", (req: HitlRequest) => {
    console.log(`\n🔔 [HITL GATE] Onay bekleniyor -> ${req.senderId} => ${req.receiverId} (${req.action})`);
    console.log(`   Özet: ${req.summary}`);
    setTimeout(() => {
      console.log(`✅ [HITL GATE] Operatör onayladı.`);
      hitlGate.resolveApproval(req.requestId, true, "operator:cli-admin", "Verified DAG release");
    }, 30);
  });

  const broker = new InterAgentSecurityBroker({ policyEngine, auditLedger, hitlGate });
  const llm = createLlmAdapterFromEnv();
  const fleet = new AgentFleetManager(broker, llm);

  fleet.spawnFleet({
    planner: 3,
    router: 3,
    coordinator: 3,
    researcher: 6,
    coder: 6,
    sandbox_executor: 3,
    analyst: 6,
    verifier: 3,
  });

  const engine = new SecureTaskEngine({ broker, fleet, llm });

  console.log("=== 🚀 SECURE PARALLEL DAG TASK ENGINE (ANTIGRAVITY / OPENCODE MODE) ===");
  console.log(`🎯 Goal     : ${goal}`);
  console.log(`🧠 Provider : ${llm.providerName}\n`);

  const report = await engine.executeGoal({ goal, tenantId: "tenant-engineering" });

  console.log(`\n📋 Execution Trace (${report.taskId}) — ${report.durationMs} ms:`);
  for (const step of report.steps) {
    const e2eeTag = step.hasConfidentialE2ee ? " [🔐 E2EE-Field]" : "";
    console.log(
      `   [Stage ${step.stage}] ${step.from} ➔ ${step.to} (${step.action}) => ${step.outcome}${e2eeTag}`,
    );
  }

  const integrity = await auditLedger.verifyIntegrity();
  console.log(
    `\n🔐 Audit Ledger Integrity: valid=${integrity.valid}, totalEntries=${integrity.totalEntries}, completed=${report.completed}`,
  );
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
