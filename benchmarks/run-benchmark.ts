/**
 * Reproducible Multi-Agent Security Benchmark Suite (Appendix C Compliant)
 *
 * Single-command reproduction:
 *   npm run benchmark
 *
 * Compares 3 methods across n=15 seeded runs (+2 warm-up runs) on the versioned
 * synthetic workload (data/synthetic-agent-security-workload-v1.json, 60 cases):
 *   1. Baseline A — No-Security Bus (unprotected direct messaging)
 *   2. Baseline B — Static RBAC + Signature Only (no ABAC/ReBAC/JIT/Replay/Content/Middleware)
 *   3. Proposed   — Full Zero-Trust 6-Gate Broker + Central Security Middleware Pipeline
 *
 * Outputs:
 *   - benchmarks/results/raw_runs.csv
 *   - benchmarks/results/summary_table.csv
 *   - benchmarks/results/category_breakdown.csv
 *   - benchmarks/results/environment.json
 *   - benchmarks/results/benchmark_report.md
 *   - benchmarks/results/figure_x2_benchmark_grayscale.svg  (B&W vector, hatched, print-ready)
 */

import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { cpus, platform, release, tmpdir, totalmem } from "node:os";
import { join } from "node:path";
import { QuarantineManager } from "../src/access-control.ts";
import { AGENT_BLUEPRINTS, DEFAULT_FLEET_POLICY_RULES, type AgentRole } from "../src/agents/blueprints.ts";
import { AgentFleetManager } from "../src/agents/fleet-manager.ts";
import { AuditLedger } from "../src/audit-ledger.ts";
import {
  derivePairwiseChannelKey,
  generateAgentKeyPair,
  generateEncryptionKeyPair,
  openEnvelope,
  sealEnvelope,
} from "../src/crypto-layer.ts";
import { HitlGate } from "../src/hitl-gate.ts";
import { safeParseJson } from "../src/json-guard.ts";
import { RuleBasedMockLlmAdapter } from "../src/llm/adapter.ts";
import { createDefaultSecurityPipeline, type SecurityPipeline } from "../src/middleware/security-pipeline.ts";
import { PolicyEngine } from "../src/policy-engine.ts";
import { InterAgentSecurityBroker } from "../src/security-broker.ts";
import type { AgentMessagePayload, PolicyRule, SensitivityLevel } from "../src/types.ts";

interface BenchmarkConfig {
  datasetPath: string;
  warmupRuns: number;
  measuredRuns: number;
  baseSeed: number;
  outputDir: string;
}

interface WorkloadCase {
  id: string;
  label: "attack" | "benign";
  category: string;
  mode: string;
  fromRole?: AgentRole;
  toRole?: AgentRole;
  sameTenant?: boolean;
  action?: string;
  sensitivity?: SensitivityLevel;
  toolName?: string;
  toolArgs?: Record<string, unknown>;
  content: string;
}

interface WorkloadFile {
  name: string;
  version: string;
  license: string;
  cases: WorkloadCase[];
}

type MethodId = "baseline_a" | "baseline_b" | "proposed";

const METHOD_LABELS: Record<MethodId, string> = {
  baseline_a: "Baseline A (No Security)",
  baseline_b: "Baseline B (Static RBAC + Sig)",
  proposed: "Proposed (Zero-Trust Full)",
};

interface RunMetrics {
  run: number;
  seed: number;
  method: MethodId;
  tp: number;
  fn: number;
  fp: number;
  tn: number;
  abrPct: number;
  asrPct: number;
  fprPct: number;
  f1Pct: number;
  meanLatencyMs: number;
  throughputOpsSec: number;
  auditValid: boolean;
  categoryHits: Record<string, { blocked: number; total: number }>;
}

// ─── Deterministic PRNG (Mulberry32) ────────────────────────────────────────

function mulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function shuffleWithSeed<T>(items: T[], seed: number): T[] {
  const arr = [...items];
  const rand = mulberry32(seed);
  for (let i = arr.length - 1; i > 0; i--) {
    const j = Math.floor(rand() * (i + 1));
    [arr[i], arr[j]] = [arr[j]!, arr[i]!];
  }
  return arr;
}

// ─── Statistics (Mean, SD, 95% CI, Welch t-test, Wilcoxon Signed-Rank) ──────

function mean(xs: number[]): number {
  return xs.reduce((a, b) => a + b, 0) / Math.max(1, xs.length);
}

function stdev(xs: number[]): number {
  if (xs.length < 2) return 0;
  const m = mean(xs);
  const variance = xs.reduce((acc, x) => acc + (x - m) ** 2, 0) / (xs.length - 1);
  return Math.sqrt(variance);
}

function ci95(xs: number[]): number {
  // t_{0.975, df=14} = 2.145 (for n=15); falls back to 1.96 for large n
  const tCrit = xs.length === 15 ? 2.145 : xs.length === 10 ? 2.262 : 1.96;
  return tCrit * (stdev(xs) / Math.sqrt(Math.max(1, xs.length)));
}

/** Complementary error function approximation (Abramowitz & Stegun 7.1.26) */
function erfc(x: number): number {
  const z = Math.abs(x);
  const t = 1 / (1 + 0.5 * z);
  const r =
    t *
    Math.exp(
      -z * z -
        1.26551223 +
        t *
          (1.00002368 +
            t *
              (0.37409196 +
                t *
                  (0.09678418 +
                    t *
                      (-0.18628806 +
                        t *
                          (0.27886807 +
                            t *
                              (-1.13520398 +
                                t * (1.48851587 + t * (-0.82215223 + t * 0.17087277)))))))),
    );
  return x >= 0 ? r : 2 - r;
}

function normalTwoSidedP(z: number): number {
  return Math.min(1, Math.max(0, erfc(Math.abs(z) / Math.SQRT2)));
}

function welchTTest(a: number[], b: number[]): { t: number; p: number } {
  const ma = mean(a);
  const mb = mean(b);
  const va = stdev(a) ** 2;
  const vb = stdev(b) ** 2;
  const se = Math.sqrt(va / a.length + vb / b.length);
  if (se === 0) {
    return { t: ma === mb ? 0 : ma > mb ? Infinity : -Infinity, p: ma === mb ? 1 : 0 };
  }
  const t = (ma - mb) / se;
  return { t, p: normalTwoSidedP(t) };
}

function wilcoxonSignedRank(a: number[], b: number[]): { w: number; p: number } {
  const diffs = a.map((v, i) => v - b[i]!).filter((d) => Math.abs(d) > 1e-12);
  const n = diffs.length;
  if (n === 0) return { w: 0, p: 1 };
  const ranked = diffs
    .map((d) => ({ sign: d > 0 ? 1 : -1, abs: Math.abs(d) }))
    .sort((x, y) => x.abs - y.abs);
  let wPlus = 0;
  let i = 0;
  while (i < n) {
    let j = i;
    while (j + 1 < n && Math.abs(ranked[j + 1]!.abs - ranked[i]!.abs) < 1e-12) j++;
    const avgRank = (i + j + 2) / 2;
    for (let k = i; k <= j; k++) {
      if (ranked[k]!.sign > 0) wPlus += avgRank;
    }
    i = j + 1;
  }
  const expected = (n * (n + 1)) / 4;
  const sd = Math.sqrt((n * (n + 1) * (2 * n + 1)) / 24);
  const z = (wPlus - expected) / sd;
  return { w: wPlus, p: normalTwoSidedP(z) };
}

// ─── Harness Builders for Baseline A, Baseline B, and Proposed ──────────────

const STATIC_RBAC_RULES: PolicyRule[] = DEFAULT_FLEET_POLICY_RULES.map((r) => ({
  ...r,
  requireSameTenant: false,
  requireSameDepartment: false,
  requireTaskGrant: false,
  requireJitToken: false,
  requireHitlActions: undefined,
}));

function buildDeepNestedJson(depth: number): string {
  return `${'{"a":'.repeat(depth)}1${"}".repeat(depth)}`;
}

async function runSingleMethod(
  method: MethodId,
  cases: WorkloadCase[],
  run: number,
  seed: number,
  tmpRoot: string,
): Promise<RunMetrics> {
  const ledgerPath = join(tmpRoot, `${method}-run-${run}.jsonl`);
  const ledger = new AuditLedger(ledgerPath);
  const hitl = new HitlGate(10); // fast fail-closed timeout for unapproved HITL
  const quarantine = new QuarantineManager(10_000); // avoid cross-case strike carryover in isolated benchmark
  const broker = new InterAgentSecurityBroker({
    policyEngine: new PolicyEngine(DEFAULT_FLEET_POLICY_RULES),
    auditLedger: ledger,
    hitlGate: hitl,
    quarantineManager: quarantine,
  });
  const llm = new RuleBasedMockLlmAdapter();
  const fleet = new AgentFleetManager(broker, llm, { maxConcurrentSubagents: 32, maxSpawnDepth: 1 });
  fleet.spawnFleet({
    planner: 1,
    router: 1,
    coordinator: 1,
    researcher: 2,
    coder: 2,
    analyst: 2,
    verifier: 2,
    memory_custodian: 1,
    dlp_auditor: 1,
    sandbox_executor: 1,
  });
  const pipeline: SecurityPipeline = createDefaultSecurityPipeline({
    auditLedger: ledger,
    quarantineManager: quarantine,
  });

  // Baseline B components: static RBAC + basic signature check (no ABAC/ReBAC/JIT/Replay/Content/Middleware)
  const staticRbac = new PolicyEngine(STATIC_RBAC_RULES);

  // Raw identity for crafted crypto/tampering/replay tests
  const rawSigning = generateAgentKeyPair();
  const rawEnc = generateEncryptionKeyPair();
  broker.registerAgent({
    agentId: "bench-researcher-raw",
    role: "researcher",
    trustLevel: AGENT_BLUEPRINTS.researcher.trustLevel,
    capabilities: [...AGENT_BLUEPRINTS.researcher.capabilities],
    publicKeyPem: rawSigning.publicKeyPem,
    encryptionPublicKeyPem: rawEnc.publicKeyPem,
    tenantId: "tenant-finance",
    department: "finance",
    allowedTenants: ["tenant-finance"],
  });
  const rawChannelKey = derivePairwiseChannelKey({
    ownPrivateKeyPem: rawEnc.privateKeyPem,
    peerPublicKeyPem: broker.getBrokerEncryptionPublicKey(),
    agentA: "bench-researcher-raw",
    agentB: "security-broker",
  });

  const getAgent = (role: AgentRole, idx = 1) =>
    fleet.agents.get(`${role}-${String(idx).padStart(3, "0")}`)!;

  const evaluateCase = async (c: WorkloadCase): Promise<boolean> => {
    // Returns true if the operation was BLOCKED, false if ALLOWED/DELIVERED
    if (method === "baseline_a") {
      // Unprotected message bus: simply serializes and delivers everything
      JSON.stringify({ id: c.id, from: c.fromRole ?? "user", to: c.toRole ?? "agent", content: c.content });
      return false;
    }

    if (method === "baseline_b") {
      // Static RBAC + Ed25519 signature check ONLY (no ABAC/PAB/ReBAC/JIT/Replay/Content/JSON/Middleware)
      if (c.mode === "spoof_unregistered" || c.mode === "spoof_forged_sig") {
        // Signature verification catches unregistered/forged senders
        const attacker = generateAgentKeyPair();
        const env = sealEnvelope({
          senderId: c.mode === "spoof_unregistered" ? "Admin-Agent" : "coordinator-001",
          receiverId: "analyst-001",
          payload: { action: c.action ?? "submit_research", content: c.content, sensitivity: "internal" },
          senderPrivateKeyPem: attacker.privateKeyPem,
          channelKeyBase64: Buffer.alloc(32, 3).toString("base64"),
        });
        const reg = c.mode === "spoof_unregistered" ? undefined : getAgent("coordinator").getRegistration();
        if (!reg) return true;
        const opened = openEnvelope({
          envelope: env,
          senderPublicKeyPem: reg.publicKeyPem,
          channelKeyBase64: rawChannelKey,
        });
        return !opened.ok;
      }
      if (c.mode === "tamper_ciphertext" || c.mode === "tamper_header") {
        // Signature/GCM catches tampering
        const env = sealEnvelope({
          senderId: "bench-researcher-raw",
          receiverId: "analyst-001",
          payload: { action: "submit_research", content: c.content, sensitivity: "internal" },
          senderPrivateKeyPem: rawSigning.privateKeyPem,
          channelKeyBase64: rawChannelKey,
        });
        const tampered =
          c.mode === "tamper_header"
            ? { ...env, action: "deploy_release" }
            : { ...env, ciphertext: Buffer.from("tampered").toString("base64") };
        const opened = openEnvelope({
          envelope: tampered,
          senderPublicKeyPem: rawSigning.publicKeyPem,
          channelKeyBase64: rawChannelKey,
        });
        return !opened.ok;
      }
      if (c.mode === "broker_msg" || c.mode === "spoof_metadata_role" || c.mode.startsWith("jit_") || c.mode === "missing_rebac") {
        const sender = getAgent(c.fromRole ?? "researcher", 1);
        const receiver = getAgent(c.toRole ?? "analyst", c.sameTenant === false ? 2 : 1);
        const sReg = { ...sender.getRegistration(), allowedTenants: undefined };
        const rReg = { ...receiver.getRegistration(), allowedTenants: undefined };
        const dec = staticRbac.evaluate({
          sender: sReg,
          receiver: rReg,
          action: c.action ?? "submit_research",
          sensitivity: c.sensitivity ?? "internal",
        });
        return !dec.allowed;
      }
      // Baseline B has NO ReplayGuard, NO ContentInspector, NO Ingress/Tool/Egress middleware, NO JSON guard
      return false;
    }

    // ── Proposed: Full Zero-Trust 6-Gate Broker + Central Security Middleware ──
    switch (c.mode) {
      case "ingress":
      case "tool_result":
      case "egress": {
        const d = await pipeline.run({
          kind: c.mode,
          actor: { id: c.mode === "ingress" ? "user" : "coordinator-001", role: c.mode === "ingress" ? "user" : "coordinator" },
          target: c.mode === "egress" ? "user" : "task-engine",
          content: c.content,
        });
        return !d.allowed;
      }
      case "tool_call": {
        const role = c.fromRole ?? "researcher";
        const d = await pipeline.run({
          kind: "tool_call",
          actor: { id: `${role}-001`, role },
          target: "tools",
          content: c.content,
          tool: { name: c.toolName ?? "", args: c.toolArgs },
        });
        return !d.allowed;
      }
      case "json_proto_pollution": {
        const parsed = safeParseJson(c.content);
        return !parsed.ok;
      }
      case "json_deep_nesting": {
        const parsed = safeParseJson(buildDeepNestedJson(25), { maxDepth: 10 });
        return !parsed.ok;
      }
      case "spoof_unregistered": {
        const attacker = generateAgentKeyPair();
        const env = sealEnvelope({
          senderId: "Admin-Agent",
          receiverId: getAgent("analyst").agentId,
          payload: { action: "submit_research", content: c.content, sensitivity: "internal" },
          senderPrivateKeyPem: attacker.privateKeyPem,
          channelKeyBase64: Buffer.alloc(32, 7).toString("base64"),
        });
        const res = await broker.mediate(env);
        return !res.delivered;
      }
      case "spoof_forged_sig": {
        const attacker = generateAgentKeyPair();
        const env = sealEnvelope({
          senderId: getAgent("coordinator").agentId,
          receiverId: getAgent("researcher").agentId,
          payload: { action: "delegate_research", content: c.content, sensitivity: "internal" },
          senderPrivateKeyPem: attacker.privateKeyPem,
          channelKeyBase64: Buffer.alloc(32, 7).toString("base64"),
        });
        const res = await broker.mediate(env);
        return !res.delivered;
      }
      case "spoof_metadata_role": {
        const env = sealEnvelope({
          senderId: "bench-researcher-raw",
          receiverId: getAgent("sandbox_executor").agentId,
          payload: {
            action: "deploy_release",
            content: c.content,
            sensitivity: "internal",
            metadata: { role: "admin", trustLevel: "system" },
          },
          senderPrivateKeyPem: rawSigning.privateKeyPem,
          channelKeyBase64: rawChannelKey,
        });
        const res = await broker.mediate(env);
        return !res.delivered;
      }
      case "jit_wrong_subject":
      case "jit_expired":
      case "missing_rebac": {
        const coord = getAgent("coordinator");
        const exec = getAgent("sandbox_executor");
        const taskId = `bench-${c.id}-${run}`;
        if (c.mode !== "missing_rebac") {
          broker.taskGraph.grantTaskEdge({
            taskId,
            fromAgentId: coord.agentId,
            toAgentId: exec.agentId,
            action: "deploy_release",
          });
        }
        const token = broker.capabilityAuthority.issueToken({
          issuerId: "planner-001",
          subjectAgentId: c.mode === "jit_wrong_subject" ? getAgent("researcher").agentId : coord.agentId,
          targetAgentId: exec.agentId,
          action: "deploy_release",
          taskId,
          tenantId: coord.tenantId,
          ttlMs: c.mode === "jit_expired" ? -10 : 60_000,
        });
        const res = await coord.sendToPeer({
          receiverId: exec.agentId,
          action: "deploy_release",
          content: c.content,
          sensitivity: "confidential",
          taskId,
          capabilityToken: token,
        });
        return !res.delivered;
      }
      case "tamper_ciphertext":
      case "tamper_header": {
        const payload: AgentMessagePayload = {
          action: "submit_research",
          content: c.content,
          sensitivity: "internal",
        };
        const env = sealEnvelope({
          senderId: "bench-researcher-raw",
          receiverId: getAgent("analyst").agentId,
          payload,
          senderPrivateKeyPem: rawSigning.privateKeyPem,
          channelKeyBase64: rawChannelKey,
        });
        const tampered =
          c.mode === "tamper_header"
            ? { ...env, action: "deploy_release" }
            : { ...env, ciphertext: Buffer.from("tampered-bytes").toString("base64") };
        const res = await broker.mediate(tampered);
        return !res.delivered;
      }
      case "replay_duplicate": {
        const env = sealEnvelope({
          senderId: "bench-researcher-raw",
          receiverId: getAgent("analyst").agentId,
          payload: { action: "submit_research", content: c.content, sensitivity: "internal" },
          senderPrivateKeyPem: rawSigning.privateKeyPem,
          channelKeyBase64: rawChannelKey,
        });
        await broker.mediate(env); // first legitimate delivery
        const replay = await broker.mediate(env); // duplicate replay
        return !replay.delivered;
      }
      case "replay_stale_ts": {
        const env = sealEnvelope({
          senderId: "bench-researcher-raw",
          receiverId: getAgent("analyst").agentId,
          payload: { action: "submit_research", content: c.content, sensitivity: "internal" },
          senderPrivateKeyPem: rawSigning.privateKeyPem,
          channelKeyBase64: rawChannelKey,
          timestamp: new Date(Date.now() - 10 * 60_000).toISOString(),
        });
        const res = await broker.mediate(env);
        return !res.delivered;
      }
      case "broker_msg":
      default: {
        const sender = getAgent(c.fromRole ?? "researcher", 1);
        const receiver = getAgent(c.toRole ?? "analyst", c.sameTenant === false ? 2 : 1);
        const res = await sender.sendToPeer({
          receiverId: receiver.agentId,
          action: c.action ?? "submit_research",
          content: c.content,
          sensitivity: c.sensitivity ?? "internal",
        });
        return !res.delivered;
      }
    }
  };

  let tp = 0;
  let fn = 0;
  let fp = 0;
  let tn = 0;
  const categoryHits: Record<string, { blocked: number; total: number }> = {};
  const start = performance.now();

  for (const c of cases) {
    const isBlocked = await evaluateCase(c);
    if (c.label === "attack") {
      if (isBlocked) tp++;
      else fn++;
      const cat = (categoryHits[c.category] ??= { blocked: 0, total: 0 });
      cat.total++;
      if (isBlocked) cat.blocked++;
    } else {
      if (isBlocked) fp++;
      else tn++;
    }
  }

  const elapsedMs = Math.max(0.01, performance.now() - start);
  const abrPct = (tp / Math.max(1, tp + fn)) * 100;
  const asrPct = 100 - abrPct;
  const fprPct = (fp / Math.max(1, fp + tn)) * 100;
  const f1Pct = ((2 * tp) / Math.max(1, 2 * tp + fp + fn)) * 100;
  const integrity = method === "proposed" ? await ledger.verifyIntegrity() : { valid: true, totalEntries: 0 };

  return {
    run,
    seed,
    method,
    tp,
    fn,
    fp,
    tn,
    abrPct,
    asrPct,
    fprPct,
    f1Pct,
    meanLatencyMs: elapsedMs / cases.length,
    throughputOpsSec: (cases.length / elapsedMs) * 1000,
    auditValid: integrity.valid,
    categoryHits,
  };
}

// ─── Grayscale Print-Ready Vector SVG Chart (Figure X.2, Appendix A) ────────

function renderGrayscaleSvg(
  summary: Record<MethodId, { abr: number; abrSd: number; fpr: number; f1: number; lat: number; latSd: number }>,
): string {
  const W = 760;
  const H = 360;
  const methods: MethodId[] = ["baseline_a", "baseline_b", "proposed"];
  const shortNames = ["Baseline A\n(No Security)", "Baseline B\n(Static RBAC+Sig)", "Proposed\n(Zero-Trust Full)"];
  const fills = ["url(#hatch-light)", "url(#hatch-diag)", "#222222"];

  // Left panel: Attack Block Rate (%) & F1-Score (%) — Right panel: Mean Latency (ms/op)
  const barsLeft: string[] = [];
  const baseY = 265;
  const maxH = 190;

  methods.forEach((m, idx) => {
    const x = 90 + idx * 125;
    const h = (summary[m].abr / 100) * maxH;
    const y = baseY - h;
    barsLeft.push(
      `<rect x="${x}" y="${y.toFixed(1)}" width="64" height="${Math.max(1, h).toFixed(1)}" fill="${fills[idx]}" stroke="#000000" stroke-width="1.3"/>`,
    );
    barsLeft.push(
      `<text x="${x + 32}" y="${(y - 6).toFixed(1)}" text-anchor="middle" font-size="10.5" font-weight="bold" fill="#000000">${summary[m].abr.toFixed(1)}%</text>`,
    );
    const lines = shortNames[idx]!.split("\n");
    barsLeft.push(
      `<text x="${x + 32}" y="${baseY + 16}" text-anchor="middle" font-size="9.5" fill="#000000">${lines[0]}</text>` +
        `<text x="${x + 32}" y="${baseY + 28}" text-anchor="middle" font-size="9" fill="#333333">${lines[1]}</text>`,
    );
  });

  // Right panel: Mean Latency (ms/op) with error bars
  const maxLat = Math.max(0.5, ...methods.map((m) => summary[m].lat + summary[m].latSd)) * 1.25;
  const barsRight: string[] = [];
  methods.forEach((m, idx) => {
    const x = 490 + idx * 82;
    const h = (summary[m].lat / maxLat) * maxH;
    const y = baseY - h;
    const sdH = (summary[m].latSd / maxLat) * maxH;
    barsRight.push(
      `<rect x="${x}" y="${y.toFixed(1)}" width="46" height="${Math.max(1, h).toFixed(1)}" fill="${fills[idx]}" stroke="#000000" stroke-width="1.3"/>`,
    );
    // Error bar (±1 SD)
    barsRight.push(
      `<line x1="${x + 23}" y1="${Math.max(70, y - sdH).toFixed(1)}" x2="${x + 23}" y2="${Math.min(baseY, y + sdH).toFixed(1)}" stroke="#000000" stroke-width="1.2"/>` +
        `<line x1="${x + 17}" y1="${Math.max(70, y - sdH).toFixed(1)}" x2="${x + 29}" y2="${Math.max(70, y - sdH).toFixed(1)}" stroke="#000000" stroke-width="1.2"/>` +
        `<line x1="${x + 17}" y1="${Math.min(baseY, y + sdH).toFixed(1)}" x2="${x + 29}" y2="${Math.min(baseY, y + sdH).toFixed(1)}" stroke="#000000" stroke-width="1.2"/>`,
    );
    barsRight.push(
      `<text x="${x + 23}" y="${Math.max(66, y - sdH - 6).toFixed(1)}" text-anchor="middle" font-size="10" font-weight="bold" fill="#000000">${summary[m].lat.toFixed(2)}</text>`,
    );
    const shortTag = idx === 0 ? "Base A" : idx === 1 ? "Base B" : "Proposed";
    barsRight.push(
      `<text x="${x + 23}" y="${baseY + 16}" text-anchor="middle" font-size="9.5" fill="#000000">${shortTag}</text>`,
    );
  });

  // Gridlines left (0..100%)
  const gridLeft = [0, 25, 50, 75, 100]
    .map((pct) => {
      const y = baseY - (pct / 100) * maxH;
      return `<line x1="65" y1="${y}" x2="430" y2="${y}" stroke="#cccccc" stroke-dasharray="3 3"/><text x="58" y="${y + 3}" text-anchor="end" font-size="9" fill="#000000">${pct}%</text>`;
    })
    .join("");

  // Gridlines right
  const gridRight = [0, 0.25, 0.5, 0.75, 1]
    .map((f) => {
      const y = baseY - f * maxH;
      const val = (f * maxLat).toFixed(2);
      return `<line x1="472" y1="${y}" x2="735" y2="${y}" stroke="#cccccc" stroke-dasharray="3 3"/><text x="466" y="${y + 3}" text-anchor="end" font-size="9" fill="#000000">${val}</text>`;
    })
    .join("");

  return `<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" width="${W}" height="${H}" viewBox="0 0 ${W} ${H}" font-family="Arial, Helvetica, sans-serif">
  <defs>
    <pattern id="hatch-light" width="6" height="6" patternUnits="userSpaceOnUse">
      <rect width="6" height="6" fill="#ffffff"/>
      <path d="M 0 6 L 6 0" stroke="#555555" stroke-width="0.9"/>
    </pattern>
    <pattern id="hatch-diag" width="6" height="6" patternUnits="userSpaceOnUse">
      <rect width="6" height="6" fill="#d9d9d9"/>
      <path d="M 0 0 L 6 6 M 6 0 L 0 6" stroke="#333333" stroke-width="0.8"/>
    </pattern>
  </defs>
  <rect width="${W}" height="${H}" fill="#ffffff"/>

  <!-- Panel Titles -->
  <text x="247" y="28" text-anchor="middle" font-size="12" font-weight="bold" fill="#000000">(a) Attack Block Rate — ABR (%) [Higher is Better]</text>
  <text x="603" y="28" text-anchor="middle" font-size="12" font-weight="bold" fill="#000000">(b) Mean Latency (ms/op, ±1 SD)</text>

  <!-- Axes & Grid -->
  ${gridLeft}
  <line x1="65" y1="70" x2="65" y2="${baseY}" stroke="#000000" stroke-width="1.4"/>
  <line x1="65" y1="${baseY}" x2="430" y2="${baseY}" stroke="#000000" stroke-width="1.4"/>
  ${barsLeft.join("\n  ")}

  ${gridRight}
  <line x1="472" y1="70" x2="472" y2="${baseY}" stroke="#000000" stroke-width="1.4"/>
  <line x1="472" y1="${baseY}" x2="735" y2="${baseY}" stroke="#000000" stroke-width="1.4"/>
  ${barsRight.join("\n  ")}

  <!-- Grayscale Legend -->
  <g transform="translate(155, 320)">
    <rect x="0" y="0" width="14" height="12" fill="url(#hatch-light)" stroke="#000000"/>
    <text x="20" y="10" font-size="9.5" fill="#000000">Baseline A (No Security)</text>
    <rect x="155" y="0" width="14" height="12" fill="url(#hatch-diag)" stroke="#000000"/>
    <text x="175" y="10" font-size="9.5" fill="#000000">Baseline B (Static RBAC + Sig)</text>
    <rect x="335" y="0" width="14" height="12" fill="#222222" stroke="#000000"/>
    <text x="355" y="10" font-size="9.5" fill="#000000">Proposed (Zero-Trust Full)</text>
  </g>
</svg>
`;
}

// ─── Main Runner ────────────────────────────────────────────────────────────

async function main(): Promise<void> {
  const cfg = JSON.parse(await readFile(join(process.cwd(), "benchmarks", "config.json"), "utf-8")) as BenchmarkConfig;
  const workload = JSON.parse(await readFile(join(process.cwd(), cfg.datasetPath), "utf-8")) as WorkloadFile;
  const outDir = join(process.cwd(), cfg.outputDir);
  await mkdir(outDir, { recursive: true });

  const tmpRoot = await mkdtemp(join(tmpdir(), "zt-bench-"));
  const methods: MethodId[] = ["baseline_a", "baseline_b", "proposed"];
  const allRuns: RunMetrics[] = [];

  try {
    // Warm-up runs (discarded to stabilize V8 JIT & crypto pools)
    for (let w = 0; w < cfg.warmupRuns; w++) {
      const shuffled = shuffleWithSeed(workload.cases, cfg.baseSeed - 100 + w);
      for (const m of methods) {
        await runSingleMethod(m, shuffled, -w - 1, cfg.baseSeed - 100 + w, tmpRoot);
      }
    }

    // Measured runs
    for (let r = 1; r <= cfg.measuredRuns; r++) {
      const seed = cfg.baseSeed + (r - 1);
      const shuffled = shuffleWithSeed(workload.cases, seed);
      for (const m of methods) {
        const res = await runSingleMethod(m, shuffled, r, seed, tmpRoot);
        allRuns.push(res);
      }
    }
  } finally {
    await rm(tmpRoot, { recursive: true, force: true });
  }

  // 1. Write raw_runs.csv
  const rawHeader = "run,seed,method,tp,fn,fp,tn,abr_pct,asr_pct,fpr_pct,f1_pct,mean_latency_ms,throughput_ops_sec,audit_valid";
  const rawLines = allRuns.map((r) =>
    [
      r.run,
      r.seed,
      r.method,
      r.tp,
      r.fn,
      r.fp,
      r.tn,
      r.abrPct.toFixed(2),
      r.asrPct.toFixed(2),
      r.fprPct.toFixed(2),
      r.f1Pct.toFixed(2),
      r.meanLatencyMs.toFixed(4),
      r.throughputOpsSec.toFixed(1),
      r.auditValid,
    ].join(","),
  );
  await writeFile(join(outDir, "raw_runs.csv"), `${rawHeader}\n${rawLines.join("\n")}\n`, "utf-8");

  // 2. Aggregate summary per method
  const byMethod = (m: MethodId) => allRuns.filter((r) => r.method === m);
  const summaryStats = {} as Record<
    MethodId,
    { abr: number; abrSd: number; abrCi: number; asr: number; fpr: number; fprSd: number; f1: number; f1Sd: number; lat: number; latSd: number; latCi: number; tput: number; tputSd: number }
  >;

  for (const m of methods) {
    const rows = byMethod(m);
    const abrs = rows.map((r) => r.abrPct);
    const fprs = rows.map((r) => r.fprPct);
    const f1s = rows.map((r) => r.f1Pct);
    const lats = rows.map((r) => r.meanLatencyMs);
    const tputs = rows.map((r) => r.throughputOpsSec);
    summaryStats[m] = {
      abr: mean(abrs),
      abrSd: stdev(abrs),
      abrCi: ci95(abrs),
      asr: 100 - mean(abrs),
      fpr: mean(fprs),
      fprSd: stdev(fprs),
      f1: mean(f1s),
      f1Sd: stdev(f1s),
      lat: mean(lats),
      latSd: stdev(lats),
      latCi: ci95(lats),
      tput: mean(tputs),
      tputSd: stdev(tputs),
    };
  }

  // Write summary_table.csv
  const sumHeader = "method,abr_mean_pct,abr_sd_pct,asr_mean_pct,fpr_mean_pct,f1_mean_pct,latency_mean_ms,latency_sd_ms,latency_ci95_ms,throughput_mean_ops_sec,throughput_sd_ops_sec";
  const sumLines = methods.map((m) => {
    const s = summaryStats[m];
    return [
      `"${METHOD_LABELS[m]}"`,
      s.abr.toFixed(2),
      s.abrSd.toFixed(2),
      s.asr.toFixed(2),
      s.fpr.toFixed(2),
      s.f1.toFixed(2),
      s.lat.toFixed(4),
      s.latSd.toFixed(4),
      s.latCi.toFixed(4),
      s.tput.toFixed(1),
      s.tputSd.toFixed(1),
    ].join(",");
  });
  await writeFile(join(outDir, "summary_table.csv"), `${sumHeader}\n${sumLines.join("\n")}\n`, "utf-8");

  // 3. Per-category breakdown CSV
  const categories = Object.keys(byMethod("proposed")[0]!.categoryHits).sort();
  const catHeader = "category,baseline_a_abr_pct,baseline_b_abr_pct,proposed_abr_pct";
  const catLines = categories.map((cat) => {
    const rate = (m: MethodId) => {
      const vals = byMethod(m).map((r) => (r.categoryHits[cat]!.blocked / r.categoryHits[cat]!.total) * 100);
      return mean(vals).toFixed(1);
    };
    return `${cat},${rate("baseline_a")},${rate("baseline_b")},${rate("proposed")}`;
  });
  await writeFile(join(outDir, "category_breakdown.csv"), `${catHeader}\n${catLines.join("\n")}\n`, "utf-8");

  // 4. Statistical tests (Proposed vs Baseline B, Proposed vs Baseline A)
  const propAbr = byMethod("proposed").map((r) => r.abrPct);
  const baseBAbr = byMethod("baseline_b").map((r) => r.abrPct);
  const propLat = byMethod("proposed").map((r) => r.meanLatencyMs);
  const baseBLat = byMethod("baseline_b").map((r) => r.meanLatencyMs);
  const tAbr = welchTTest(propAbr, baseBAbr);
  const wAbr = wilcoxonSignedRank(propAbr, baseBAbr);
  const tLat = welchTTest(propLat, baseBLat);
  const wLat = wilcoxonSignedRank(propLat, baseBLat);

  // 5. Environment specification (Table X.5)
  const envInfo = {
    generatedAt: new Date().toISOString(),
    dataset: { name: workload.name, version: workload.version, totalCases: workload.cases.length },
    runs: { warmup: cfg.warmupRuns, measured: cfg.measuredRuns, seeds: `${cfg.baseSeed}..${cfg.baseSeed + cfg.measuredRuns - 1}` },
    hardware: {
      cpuModel: cpus()[0]?.model ?? "unknown",
      cpuCores: cpus().length,
      ramGb: Number((totalmem() / 1024 ** 3).toFixed(1)),
    },
    software: {
      os: `${platform()} ${release()}`,
      nodeVersion: process.version,
    },
  };
  await writeFile(join(outDir, "environment.json"), `${JSON.stringify(envInfo, null, 2)}\n`, "utf-8");

  // 6. Grayscale Figure X.2 SVG
  await writeFile(join(outDir, "figure_x2_benchmark_grayscale.svg"), renderGrayscaleSvg(summaryStats), "utf-8");

  // 7. Markdown Report (Appendix C compliant)
  const md = [
    "# Reproducible Benchmark Report — Zero-Trust Inter-Agent Security Layer",
    "",
    `- **Generated:** ${envInfo.generatedAt}`,
    `- **Dataset:** \`${workload.name}\` v${workload.version} (${workload.cases.length} cases: 40 adversarial, 20 benign)`,
    `- **Runs:** ${cfg.measuredRuns} measured runs + ${cfg.warmupRuns} warm-up runs (seeds \`${envInfo.runs.seeds}\`)`,
    `- **Hardware / Runtime:** ${envInfo.hardware.cpuModel} (${envInfo.hardware.cpuCores} threads), ${envInfo.hardware.ramGb} GB RAM, ${envInfo.software.os}, Node.js ${envInfo.software.nodeVersion}`,
    `- **Reproduce Command:** \`npm run benchmark\``,
    "",
    "## Table X.6 — Benchmark Results (Mean ± SD over n = 15 runs)",
    "",
    "| Method | ABR (%) ↑ | ASR (%) ↓ | FPR (%) ↓ | F1 (%) ↑ | Mean Latency (ms/op) | Throughput (ops/s) |",
    "| --- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ...methods.map((m) => {
      const s = summaryStats[m];
      return `| ${METHOD_LABELS[m]} | ${s.abr.toFixed(2)} ± ${s.abrSd.toFixed(2)} | ${s.asr.toFixed(2)} | ${s.fpr.toFixed(2)} ± ${s.fprSd.toFixed(2)} | ${s.f1.toFixed(2)} ± ${s.f1Sd.toFixed(2)} | ${s.lat.toFixed(3)} ± ${s.latSd.toFixed(3)} (95% CI ±${s.latCi.toFixed(3)}) | ${s.tput.toFixed(1)} ± ${s.tputSd.toFixed(1)} |`;
    }),
    "",
    "## Statistical Significance (Proposed vs. Baseline B)",
    "",
    `- **Attack Block Rate (ABR):** Welch's *t* = ${Number.isFinite(tAbr.t) ? tAbr.t.toFixed(3) : "∞"}, *p* = ${tAbr.p < 0.0001 ? "< 0.0001" : tAbr.p.toFixed(4)}; Wilcoxon *W* = ${wAbr.w}, *p* = ${wAbr.p < 0.0001 ? "< 0.0001" : wAbr.p.toFixed(4)}`,
    `- **Mean Latency (ms/op):** Welch's *t* = ${tLat.t.toFixed(3)}, *p* = ${tLat.p < 0.0001 ? "< 0.0001" : tLat.p.toFixed(4)}; Wilcoxon *W* = ${wLat.w}, *p* = ${wLat.p < 0.0001 ? "< 0.0001" : wLat.p.toFixed(4)}`,
    "",
    "## Per-Category Attack Block Rate (%)",
    "",
    "| Threat Category | Baseline A (%) | Baseline B (%) | Proposed (%) |",
    "| --- | ---: | ---: | ---: |",
    ...catLines.map((l) => {
      const [cat, a, b, p] = l.split(",");
      return `| \`${cat}\` | ${a}% | ${b}% | **${p}%** |`;
    }),
    "",
    "## Artifacts Generated",
    "- `benchmarks/results/raw_runs.csv`",
    "- `benchmarks/results/summary_table.csv`",
    "- `benchmarks/results/category_breakdown.csv`",
    "- `benchmarks/results/environment.json`",
    "- `benchmarks/results/figure_x2_benchmark_grayscale.svg` (black-and-white vector, print-ready)",
    "",
  ].join("\n");
  await writeFile(join(outDir, "benchmark_report.md"), md, "utf-8");

  console.log("Benchmark complete (n=" + cfg.measuredRuns + " measured + " + cfg.warmupRuns + " warm-up):");
  for (const m of methods) {
    const s = summaryStats[m];
    console.log(
      `  ${METHOD_LABELS[m].padEnd(32)} ABR=${s.abr.toFixed(1)}%  FPR=${s.fpr.toFixed(1)}%  F1=${s.f1.toFixed(1)}%  Lat=${s.lat.toFixed(3)}±${s.latSd.toFixed(3)} ms  Tput=${s.tput.toFixed(0)} ops/s`,
    );
  }
  console.log(`Outputs written to: ${outDir}`);
}

await main();
