/**
 * Central Inter-Agent Security Broker (Zero-Trust Mediation Bus)
 *
 * Every message between Agent A and Agent B passes through 5 sequential security gates:
 *   Gate 1: Identity, Signature (Ed25519), Confidentiality (AES-256-GCM) & Replay Protection
 *   Gate 2: Rate Limiting & Zero-Trust Capability/RBAC Policy Evaluation
 *   Gate 3: Content Inspection (Prompt Injection Blocking + DLP Secret/PII Redaction)
 *   Gate 4: Human-in-the-Loop (HITL) Escalation for privileged/destructive actions
 *   Gate 5: Tamper-Evident SHA-256 Hash-Chained Audit Logging
 */

import {
  CapabilityTokenAuthority,
  QuarantineManager,
  TaskGraphStore,
} from "./access-control.ts";
import { AuditLedger } from "./audit-ledger.ts";
import { inspectAndSanitizeContent, wrapPeerAgentMessage } from "./content-inspector.ts";
import {
  derivePairwiseChannelKey,
  generateEncryptionKeyPair,
  openEnvelope,
  ReplayGuard,
  type AgentKeyPair,
} from "./crypto-layer.ts";
import { HitlGate } from "./hitl-gate.ts";
import { inspectJsonStructure, validateEnvelopeSchema } from "./json-guard.ts";
import { AgentRateLimiter, PolicyEngine } from "./policy-engine.ts";
import type {
  AgentRegistration,
  BrokerDeliveryResult,
  SecureEnvelope,
} from "./types.ts";

export interface SecurityBrokerConfig {
  policyEngine: PolicyEngine;
  auditLedger: AuditLedger;
  hitlGate?: HitlGate;
  rateLimiter?: AgentRateLimiter;
  replayGuard?: ReplayGuard;
  taskGraph?: TaskGraphStore;
  capabilityAuthority?: CapabilityTokenAuthority;
  quarantineManager?: QuarantineManager;
  /** Redact detected PII/secrets instead of dropping the message (default: true) */
  redactDlp?: boolean;
}

export class InterAgentSecurityBroker {
  private readonly agents: Map<string, AgentRegistration> = new Map();
  private readonly channelKeys: Map<string, string> = new Map();
  private readonly brokerEncryptionKeys: AgentKeyPair;
  private readonly policyEngine: PolicyEngine;
  private readonly auditLedger: AuditLedger;
  readonly hitlGate: HitlGate;
  readonly taskGraph: TaskGraphStore;
  readonly capabilityAuthority: CapabilityTokenAuthority;
  readonly quarantineManager: QuarantineManager;
  private readonly rateLimiter: AgentRateLimiter;
  private readonly replayGuard: ReplayGuard;
  private readonly redactDlp: boolean;

  constructor(config: SecurityBrokerConfig) {
    this.brokerEncryptionKeys = generateEncryptionKeyPair();
    this.policyEngine = config.policyEngine;
    this.auditLedger = config.auditLedger;
    this.hitlGate = config.hitlGate ?? new HitlGate();
    this.taskGraph = config.taskGraph ?? new TaskGraphStore();
    this.capabilityAuthority = config.capabilityAuthority ?? new CapabilityTokenAuthority();
    this.quarantineManager = config.quarantineManager ?? new QuarantineManager(3);
    this.rateLimiter = config.rateLimiter ?? new AgentRateLimiter(60);
    this.replayGuard = config.replayGuard ?? new ReplayGuard(60_000);
    this.redactDlp = config.redactDlp ?? true;
  }

  /** Public X25519 key of the broker for O(N) scalable ECDH channel key derivation */
  getBrokerEncryptionPublicKey(): string {
    return this.brokerEncryptionKeys.publicKeyPem;
  }

  registerAgent(agent: AgentRegistration): void {
    this.agents.set(agent.agentId, agent);
  }

  /** Immediately revokes & removes an ephemeral agent's identity on task teardown */
  unregisterAgent(agentId: string): boolean {
    for (const key of Array.from(this.channelKeys.keys())) {
      if (key.startsWith(`${agentId}->`) || key.endsWith(`->${agentId}`)) {
        this.channelKeys.delete(key);
      }
    }
    return this.agents.delete(agentId);
  }

  getAgentCount(): number {
    return this.agents.size;
  }

  /** Shared hash-chained ledger so the central middleware pipeline writes into the same audit chain */
  getAuditLedger(): AuditLedger {
    return this.auditLedger;
  }

  /** Register a shared AES-256-GCM session key for an ordered pair (sender -> receiver) */
  registerChannelKey(senderId: string, receiverId: string, keyBase64: string): void {
    this.channelKeys.set(`${senderId}->${receiverId}`, keyBase64);
  }

  private getChannelKey(sender: AgentRegistration, receiverId: string): string | undefined {
    const explicit =
      this.channelKeys.get(`${sender.agentId}->${receiverId}`) ??
      this.channelKeys.get(`${receiverId}->${sender.agentId}`);
    if (explicit) {
      return explicit;
    }
    if (sender.encryptionPublicKeyPem) {
      return derivePairwiseChannelKey({
        ownPrivateKeyPem: this.brokerEncryptionKeys.privateKeyPem,
        peerPublicKeyPem: sender.encryptionPublicKeyPem,
        agentA: sender.agentId,
        agentB: "security-broker",
      });
    }
    return undefined;
  }

  async mediate(envelope: SecureEnvelope): Promise<BrokerDeliveryResult> {
    // ── Gate -1: OWASP JSON Schema & Prototype Pollution Guard ──
    const envCheck = validateEnvelopeSchema(envelope);
    if (!envCheck.valid) {
      const reason = `JSON security violation: ${envCheck.reason}`;
      await this.auditLedger.record({
        messageId: typeof envelope?.messageId === "string" ? envelope.messageId : "invalid",
        senderId: typeof envelope?.senderId === "string" ? envelope.senderId : "unknown",
        receiverId: typeof envelope?.receiverId === "string" ? envelope.receiverId : "unknown",
        action: typeof envelope?.action === "string" ? envelope.action : "unknown",
        outcome: "blocked_json_security",
        details: reason,
      });
      return {
        delivered: false,
        outcome: "blocked_json_security",
        messageId: typeof envelope?.messageId === "string" ? envelope.messageId : "invalid",
        reason,
      };
    }

    const sender = this.agents.get(envelope.senderId);
    const receiver = this.agents.get(envelope.receiverId);

    if (!sender || !receiver) {
      const reason = `Unregistered agent(s): sender="${envelope.senderId}", receiver="${envelope.receiverId}".`;
      await this.auditLedger.record({
        messageId: envelope.messageId,
        senderId: envelope.senderId,
        receiverId: envelope.receiverId,
        action: envelope.action,
        outcome: "blocked_crypto",
        details: reason,
      });
      return { delivered: false, outcome: "blocked_crypto", messageId: envelope.messageId, reason };
    }

    // ── Gate 0: Quarantine / Live Revocation Check (Blast-Radius Containment) ──
    const quarantineRec = this.quarantineManager.isQuarantined(sender.agentId);
    if (quarantineRec) {
      const reason = `Agent "${sender.agentId}" is quarantined: ${quarantineRec.reason}`;
      await this.auditLedger.record({
        messageId: envelope.messageId,
        senderId: sender.agentId,
        receiverId: receiver.agentId,
        action: envelope.action,
        outcome: "blocked_quarantined",
        details: reason,
      });
      return {
        delivered: false,
        outcome: "blocked_quarantined",
        messageId: envelope.messageId,
        reason,
      };
    }

    // ── Gate 1A: Rate Limit ──
    const rateCheck = this.rateLimiter.allow(sender.agentId);
    if (!rateCheck.allowed) {
      const reason = `Rate limit exceeded for agent "${sender.agentId}".`;
      await this.auditLedger.record({
        messageId: envelope.messageId,
        senderId: sender.agentId,
        receiverId: receiver.agentId,
        action: envelope.action,
        outcome: "blocked_rate_limit",
        details: reason,
      });
      return { delivered: false, outcome: "blocked_rate_limit", messageId: envelope.messageId, reason };
    }

    // ── Gate 1B: Replay Protection ──
    const replayCheck = this.replayGuard.checkAndRecord(
      sender.agentId,
      envelope.nonce,
      envelope.timestamp,
    );
    if (!replayCheck.valid) {
      const reason = replayCheck.reason ?? "Replay check failed.";
      await this.auditLedger.record({
        messageId: envelope.messageId,
        senderId: sender.agentId,
        receiverId: receiver.agentId,
        action: envelope.action,
        outcome: "blocked_replay",
        details: reason,
      });
      return { delivered: false, outcome: "blocked_replay", messageId: envelope.messageId, reason };
    }

    // ── Gate 1C: Ed25519 Signature + AES-256-GCM Decryption ──
    const channelKey = this.getChannelKey(sender, receiver.agentId);
    if (!channelKey) {
      const reason = `No encrypted channel key established between "${sender.agentId}" and "${receiver.agentId}".`;
      await this.auditLedger.record({
        messageId: envelope.messageId,
        senderId: sender.agentId,
        receiverId: receiver.agentId,
        action: envelope.action,
        outcome: "blocked_crypto",
        details: reason,
      });
      return { delivered: false, outcome: "blocked_crypto", messageId: envelope.messageId, reason };
    }

    const opened = openEnvelope({
      envelope,
      senderPublicKeyPem: sender.publicKeyPem,
      channelKeyBase64: channelKey,
    });
    if (!opened.ok) {
      await this.auditLedger.record({
        messageId: envelope.messageId,
        senderId: sender.agentId,
        receiverId: receiver.agentId,
        action: envelope.action,
        outcome: "blocked_crypto",
        details: opened.reason,
      });
      return {
        delivered: false,
        outcome: "blocked_crypto",
        messageId: envelope.messageId,
        reason: opened.reason,
      };
    }

    const payload = opened.payload;

    // Inspect decrypted payload structure (depth, prototype pollution, size limits)
    const payloadStruct = inspectJsonStructure(payload, { maxDepth: 8, maxStringLength: 32_768 });
    if (!payloadStruct.valid) {
      const reason = `Decrypted payload JSON security violation: ${payloadStruct.reason}`;
      this.quarantineManager.recordViolation(sender.agentId, reason);
      await this.auditLedger.record({
        messageId: envelope.messageId,
        senderId: sender.agentId,
        receiverId: receiver.agentId,
        action: envelope.action,
        outcome: "blocked_json_security",
        details: reason,
      });
      return {
        delivered: false,
        outcome: "blocked_json_security",
        messageId: envelope.messageId,
        reason,
      };
    }

    // ── Gate 2: Zero-Trust Capability, PAB & ABAC Policy Engine ──
    const policyDecision = this.policyEngine.evaluate({
      sender,
      receiver,
      action: payload.action,
      sensitivity: payload.sensitivity,
    });

    if (!policyDecision.allowed) {
      const outcome =
        policyDecision.denialCategory === "pab"
          ? "blocked_pab"
          : policyDecision.denialCategory === "abac"
            ? "blocked_abac"
            : "blocked_policy";
      this.quarantineManager.recordViolation(sender.agentId, policyDecision.reason);
      await this.auditLedger.record({
        messageId: envelope.messageId,
        senderId: sender.agentId,
        receiverId: receiver.agentId,
        action: payload.action,
        outcome,
        details: policyDecision.reason,
      });
      return {
        delivered: false,
        outcome,
        messageId: envelope.messageId,
        reason: policyDecision.reason,
      };
    }

    // ── Gate 2B: ReBAC Task-Graph Ephemeral Tuple Check ──
    if (policyDecision.requiresTaskGrant) {
      const rebac = this.taskGraph.hasActiveGrant({
        taskId: payload.taskId,
        fromAgentId: sender.agentId,
        toAgentId: receiver.agentId,
        action: payload.action,
      });
      if (!rebac.allowed) {
        this.quarantineManager.recordViolation(sender.agentId, rebac.reason);
        await this.auditLedger.record({
          messageId: envelope.messageId,
          senderId: sender.agentId,
          receiverId: receiver.agentId,
          action: payload.action,
          outcome: "blocked_rebac",
          details: rebac.reason,
        });
        return {
          delivered: false,
          outcome: "blocked_rebac",
          messageId: envelope.messageId,
          reason: rebac.reason,
        };
      }
    }

    // ── Gate 2C: Task-Scoped JIT Capability Token Verification ──
    if (policyDecision.requiresJitToken) {
      const jit = this.capabilityAuthority.verifyToken({
        token: payload.capabilityToken,
        expectedSenderId: sender.agentId,
        expectedReceiverId: receiver.agentId,
        expectedAction: payload.action,
        expectedTaskId: payload.taskId,
        expectedTenantId: sender.tenantId,
      });
      if (!jit.valid) {
        this.quarantineManager.recordViolation(sender.agentId, jit.reason);
        await this.auditLedger.record({
          messageId: envelope.messageId,
          senderId: sender.agentId,
          receiverId: receiver.agentId,
          action: payload.action,
          outcome: "blocked_jit_token",
          details: jit.reason,
        });
        return {
          delivered: false,
          outcome: "blocked_jit_token",
          messageId: envelope.messageId,
          reason: jit.reason,
        };
      }
    }

    // ── Gate 3: Content Security (Prompt Injection & DLP) ──
    const inspection = inspectAndSanitizeContent(payload.content, {
      redactDlp: this.redactDlp,
    });

    if (!inspection.safe) {
      const reason = `Prompt injection / malicious directive blocked: [${inspection.injectionFindings.join(", ")}]`;
      this.quarantineManager.recordViolation(sender.agentId, reason);
      await this.auditLedger.record({
        messageId: envelope.messageId,
        senderId: sender.agentId,
        receiverId: receiver.agentId,
        action: payload.action,
        outcome: "blocked_injection",
        details: reason,
      });
      return {
        delivered: false,
        outcome: "blocked_injection",
        messageId: envelope.messageId,
        reason,
        inspection,
      };
    }

    const sanitizedPayload = {
      ...payload,
      content: inspection.sanitizedContent,
    };

    // ── Gate 4: Human-in-the-Loop (HITL) Escalation ──
    let hitlDecision;
    if (policyDecision.requiresHitl) {
      hitlDecision = await this.hitlGate.requestApproval({
        senderId: sender.agentId,
        receiverId: receiver.agentId,
        action: payload.action,
        summary: sanitizedPayload.content.slice(0, 200),
        reason: policyDecision.reason,
      });

      if (!hitlDecision.approved) {
        const outcome =
          hitlDecision.decidedBy === "timeout"
            ? "blocked_hitl_timeout"
            : "blocked_hitl_denied";
        const reason = `HITL blocked (${hitlDecision.decidedBy}): ${hitlDecision.reason ?? "Denied by operator"}`;
        await this.auditLedger.record({
          messageId: envelope.messageId,
          senderId: sender.agentId,
          receiverId: receiver.agentId,
          action: payload.action,
          outcome,
          details: reason,
        });
        return {
          delivered: false,
          outcome,
          messageId: envelope.messageId,
          reason,
          inspection,
          hitlDecision,
        };
      }

      await this.auditLedger.record({
        messageId: envelope.messageId,
        senderId: sender.agentId,
        receiverId: receiver.agentId,
        action: payload.action,
        outcome: "hitl_approved",
        details: `Approved by ${hitlDecision.decidedBy}`,
      });
    }

    // ── Gate 5: Safe Boundary Wrapping & Audit Delivery ──
    const wrappedPromptContent = wrapPeerAgentMessage({
      senderId: sender.agentId,
      senderRole: sender.role,
      action: sanitizedPayload.action,
      content: sanitizedPayload.content,
    });

    const outcome = inspection.wasRedacted ? "delivered_redacted" : "delivered";
    const details = inspection.wasRedacted
      ? `Delivered with DLP redaction: [${inspection.dlpFindings.join(", ")}]`
      : `Delivered cleanly (rule: ${policyDecision.matchedRuleId ?? "n/a"})`;

    await this.auditLedger.record({
      messageId: envelope.messageId,
      senderId: sender.agentId,
      receiverId: receiver.agentId,
      action: sanitizedPayload.action,
      outcome,
      details,
    });

    return {
      delivered: true,
      outcome,
      messageId: envelope.messageId,
      reason: details,
      payload: sanitizedPayload,
      wrappedPromptContent,
      inspection,
      hitlDecision,
    };
  }
}
