/**
 * Advanced Zero-Trust Blast-Radius Containment Controls (Beyond Coarse RBAC)
 *
 * Implements:
 *  1. TaskGraphStore (ReBAC / OpenFGA-style Ephemeral Task Relationship Tuples)
 *  2. CapabilityTokenAuthority (Task-Scoped, Ed25519-Signed JIT Capability Tokens)
 *  3. QuarantineManager (Per-Agent Behavioral Circuit Breaker & Live Revocation List)
 */

import { EventEmitter } from "node:events";
import { randomUUID, sign, verify } from "node:crypto";
import { generateAgentKeyPair, type AgentKeyPair } from "./crypto-layer.ts";

// ─── 1. ReBAC Task-Graph Store (Ephemeral Relationship Tuples) ───────────────

export interface TaskRelationshipTuple {
  taskId: string;
  fromAgentId: string;
  toAgentId: string;
  action: string;
  expiresAtMs: number;
}

export class TaskGraphStore {
  private readonly tuples: Map<string, TaskRelationshipTuple> = new Map();

  private keyOf(taskId: string, fromAgentId: string, toAgentId: string, action: string): string {
    return `${taskId}|${fromAgentId}|${toAgentId}|${action}`;
  }

  /** Grants a time-bounded, task-scoped relationship between two specific agents */
  grantTaskEdge(params: {
    taskId: string;
    fromAgentId: string;
    toAgentId: string;
    action: string;
    ttlMs?: number;
  }): TaskRelationshipTuple {
    const tuple: TaskRelationshipTuple = {
      taskId: params.taskId,
      fromAgentId: params.fromAgentId,
      toAgentId: params.toAgentId,
      action: params.action,
      expiresAtMs: Date.now() + (params.ttlMs ?? 300_000),
    };
    this.tuples.set(
      this.keyOf(tuple.taskId, tuple.fromAgentId, tuple.toAgentId, tuple.action),
      tuple,
    );
    return tuple;
  }

  /** Checks whether an active, unexpired ReBAC edge exists for this exact task & agent pair */
  hasActiveGrant(params: {
    taskId?: string;
    fromAgentId: string;
    toAgentId: string;
    action: string;
    nowMs?: number;
  }): { allowed: boolean; reason: string } {
    if (!params.taskId) {
      return { allowed: false, reason: "ReBAC denial: missing taskId for task-scoped action." };
    }
    const now = params.nowMs ?? Date.now();
    const key = this.keyOf(params.taskId, params.fromAgentId, params.toAgentId, params.action);
    const tuple = this.tuples.get(key);
    if (!tuple) {
      return {
        allowed: false,
        reason: `ReBAC denial: no task-graph edge for (${params.fromAgentId} -> ${params.toAgentId}, action=${params.action}, task=${params.taskId}).`,
      };
    }
    if (now > tuple.expiresAtMs) {
      this.tuples.delete(key);
      return { allowed: false, reason: `ReBAC denial: task-graph edge expired for task "${params.taskId}".` };
    }
    return { allowed: true, reason: `ReBAC verified for task "${params.taskId}".` };
  }

  /** Immediately revokes all relationship tuples belonging to a finished or compromised task */
  revokeTask(taskId: string): number {
    let removed = 0;
    for (const [key, tuple] of this.tuples.entries()) {
      if (tuple.taskId === taskId) {
        this.tuples.delete(key);
        removed++;
      }
    }
    return removed;
  }
}

// ─── 2. Task-Scoped JIT Capability Token Authority ───────────────────────────

export interface JitCapabilityClaims {
  tokenId: string;
  issuerId: string;
  subjectAgentId: string;
  targetAgentId: string;
  action: string;
  taskId: string;
  tenantId?: string;
  issuedAtMs: number;
  expiresAtMs: number;
}

export class CapabilityTokenAuthority {
  private readonly signingKeys: AgentKeyPair;
  private readonly revokedTokens: Set<string> = new Set();

  constructor() {
    this.signingKeys = generateAgentKeyPair();
  }

  /** Issues a short-lived, Ed25519-signed JIT token bound to one agent, target, action, and task */
  issueToken(params: {
    issuerId: string;
    subjectAgentId: string;
    targetAgentId: string;
    action: string;
    taskId: string;
    tenantId?: string;
    ttlMs?: number;
  }): string {
    const now = Date.now();
    const claims: JitCapabilityClaims = {
      tokenId: randomUUID(),
      issuerId: params.issuerId,
      subjectAgentId: params.subjectAgentId,
      targetAgentId: params.targetAgentId,
      action: params.action,
      taskId: params.taskId,
      tenantId: params.tenantId,
      issuedAtMs: now,
      expiresAtMs: now + (params.ttlMs ?? 60_000),
    };
    const payloadB64 = Buffer.from(JSON.stringify(claims), "utf-8").toString("base64url");
    const sigB64 = sign(null, Buffer.from(payloadB64, "utf-8"), this.signingKeys.privateKeyPem).toString("base64url");
    return `${payloadB64}.${sigB64}`;
  }

  verifyToken(params: {
    token?: string;
    expectedSenderId: string;
    expectedReceiverId: string;
    expectedAction: string;
    expectedTaskId?: string;
    expectedTenantId?: string;
    nowMs?: number;
  }): { valid: boolean; reason: string; claims?: JitCapabilityClaims } {
    if (!params.token) {
      return { valid: false, reason: "JIT token missing for privileged action." };
    }
    const parts = params.token.split(".");
    if (parts.length !== 2) {
      return { valid: false, reason: "Malformed JIT capability token." };
    }
    const [payloadB64, sigB64] = parts;
    const sigOk = verify(
      null,
      Buffer.from(payloadB64, "utf-8"),
      this.signingKeys.publicKeyPem,
      Buffer.from(sigB64, "base64url"),
    );
    if (!sigOk) {
      return { valid: false, reason: "JIT capability token signature verification failed." };
    }

    const claims = JSON.parse(Buffer.from(payloadB64, "base64url").toString("utf-8")) as JitCapabilityClaims;
    const now = params.nowMs ?? Date.now();

    if (this.revokedTokens.has(claims.tokenId)) {
      return { valid: false, reason: "JIT capability token has been revoked." };
    }
    if (now > claims.expiresAtMs) {
      return { valid: false, reason: "JIT capability token expired." };
    }
    if (claims.subjectAgentId !== params.expectedSenderId) {
      return { valid: false, reason: `JIT token subject mismatch (bound to "${claims.subjectAgentId}", used by "${params.expectedSenderId}").` };
    }
    if (claims.targetAgentId !== params.expectedReceiverId) {
      return { valid: false, reason: `JIT token target mismatch (bound to "${claims.targetAgentId}").` };
    }
    if (claims.action !== params.expectedAction) {
      return { valid: false, reason: `JIT token action mismatch (bound to "${claims.action}").` };
    }
    if (params.expectedTaskId && claims.taskId !== params.expectedTaskId) {
      return { valid: false, reason: `JIT token task mismatch (bound to "${claims.taskId}").` };
    }
    if (params.expectedTenantId && claims.tenantId && claims.tenantId !== params.expectedTenantId) {
      return { valid: false, reason: `JIT token tenant mismatch (bound to "${claims.tenantId}").` };
    }

    return { valid: true, reason: `JIT token ${claims.tokenId} verified.`, claims };
  }

  revokeToken(tokenId: string): void {
    this.revokedTokens.add(tokenId);
  }
}

// ─── 3. Behavioral Circuit Breaker & Agent Quarantine (Live CRL) ─────────────

export interface QuarantineRecord {
  agentId: string;
  quarantinedAt: string;
  reason: string;
  strikes: number;
}

export class QuarantineManager extends EventEmitter {
  private readonly strikeThreshold: number;
  private readonly strikes: Map<string, number> = new Map();
  private readonly quarantined: Map<string, QuarantineRecord> = new Map();

  constructor(strikeThreshold = 2) {
    super();
    this.strikeThreshold = Math.max(1, strikeThreshold);
  }

  isQuarantined(agentId: string): QuarantineRecord | undefined {
    return this.quarantined.get(agentId);
  }

  /**
   * Records a security violation for a specific agent.
   * When strikes reach `strikeThreshold`, ONLY this agent is isolated & revoked;
   * all other agents of the same role keep running unaffected.
   */
  recordViolation(agentId: string, reason: string): { quarantinedNow: boolean; strikes: number } {
    const nextStrikes = (this.strikes.get(agentId) ?? 0) + 1;
    this.strikes.set(agentId, nextStrikes);

    if (nextStrikes >= this.strikeThreshold && !this.quarantined.has(agentId)) {
      const record: QuarantineRecord = {
        agentId,
        quarantinedAt: new Date().toISOString(),
        reason: `Auto-quarantined after ${nextStrikes} security violations (latest: ${reason})`,
        strikes: nextStrikes,
      };
      this.quarantined.set(agentId, record);
      this.emit("agent-quarantined", record);
      return { quarantinedNow: true, strikes: nextStrikes };
    }

    return { quarantinedNow: false, strikes: nextStrikes };
  }

  quarantineAgent(agentId: string, reason: string): QuarantineRecord {
    const record: QuarantineRecord = {
      agentId,
      quarantinedAt: new Date().toISOString(),
      reason,
      strikes: this.strikes.get(agentId) ?? this.strikeThreshold,
    };
    this.quarantined.set(agentId, record);
    this.emit("agent-quarantined", record);
    return record;
  }

  releaseAgent(agentId: string): boolean {
    this.strikes.delete(agentId);
    return this.quarantined.delete(agentId);
  }

  listQuarantined(): QuarantineRecord[] {
    return Array.from(this.quarantined.values());
  }
}
