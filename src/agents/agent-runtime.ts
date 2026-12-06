/**
 * Autonomous AI Agent Runtime
 *
 * Lightweight in-memory agent instance designed to scale to 50-100+ concurrent agents:
 * - Holds its own Ed25519 signing identity + X25519 encryption keypair
 * - Derives its unique AES-256-GCM broker session key in O(1) via X25519 ECDH + HKDF
 * - Uses a pluggable LlmAdapter (Mock or local Ollama) with its role System Prompt
 */

import {
  derivePairwiseChannelKey,
  generateAgentKeyPair,
  generateEncryptionKeyPair,
  openConfidentialField,
  sealConfidentialField,
  sealEnvelope,
  type AgentKeyPair,
} from "../crypto-layer.ts";
import type { AgentDecisionRequest, LlmAdapter } from "../llm/adapter.ts";
import type { InterAgentSecurityBroker } from "../security-broker.ts";
import type {
  AgentRegistration,
  BrokerDeliveryResult,
  SensitivityLevel,
} from "../types.ts";
import type { AgentBlueprint } from "./blueprints.ts";

export class AutonomousAgent {
  readonly agentId: string;
  readonly blueprint: AgentBlueprint;
  readonly tenantId: string;
  readonly department: string;
  readonly allowedTenants: string[];
  private readonly signingKeys: AgentKeyPair;
  private readonly encryptionKeys: AgentKeyPair;
  private readonly broker: InterAgentSecurityBroker;
  private readonly llm: LlmAdapter;
  private readonly brokerChannelKey: string;
  readonly inbox: string[] = [];

  constructor(params: {
    agentId: string;
    blueprint: AgentBlueprint;
    broker: InterAgentSecurityBroker;
    llm: LlmAdapter;
    tenantId?: string;
    department?: string;
    allowedTenants?: string[];
  }) {
    this.agentId = params.agentId;
    this.blueprint = params.blueprint;
    this.tenantId = params.tenantId ?? "tenant-default";
    this.department = params.department ?? "general";
    this.allowedTenants = params.allowedTenants ?? [this.tenantId];
    this.broker = params.broker;
    this.llm = params.llm;

    this.signingKeys = generateAgentKeyPair();
    this.encryptionKeys = generateEncryptionKeyPair();

    // Register public identity, X25519 key, ABAC attributes & PAB boundaries (O(1) per agent)
    this.broker.registerAgent(this.getRegistration());

    // Derive unique AES-256-GCM session key with the broker via X25519 ECDH + HKDF
    this.brokerChannelKey = derivePairwiseChannelKey({
      ownPrivateKeyPem: this.encryptionKeys.privateKeyPem,
      peerPublicKeyPem: this.broker.getBrokerEncryptionPublicKey(),
      agentA: this.agentId,
      agentB: "security-broker",
    });
  }

  getRegistration(): AgentRegistration {
    return {
      agentId: this.agentId,
      role: this.blueprint.role,
      trustLevel: this.blueprint.trustLevel,
      capabilities: [...this.blueprint.capabilities],
      publicKeyPem: this.signingKeys.publicKeyPem,
      encryptionPublicKeyPem: this.encryptionKeys.publicKeyPem,
      tenantId: this.tenantId,
      department: this.department,
      allowedTenants: [...this.allowedTenants],
    };
  }

  /** Seal and send an encrypted, signed message to a peer agent via the Zero-Trust Broker */
  async sendToPeer(params: {
    receiverId: string;
    action: string;
    content: string;
    sensitivity?: SensitivityLevel;
    taskId?: string;
    capabilityToken?: string;
    /** Optional receiver X25519 public key + secret text for broker-blind Field-Level E2EE */
    confidentialSecret?: { plaintext: string; receiverEncryptionPublicKeyPem: string };
  }): Promise<BrokerDeliveryResult> {
    const confidentialBlob = params.confidentialSecret
      ? sealConfidentialField({
          plaintext: params.confidentialSecret.plaintext,
          receiverEncryptionPublicKeyPem: params.confidentialSecret.receiverEncryptionPublicKeyPem,
          senderId: this.agentId,
          receiverId: params.receiverId,
          taskId: params.taskId,
        })
      : undefined;

    const envelope = sealEnvelope({
      senderId: this.agentId,
      receiverId: params.receiverId,
      senderPrivateKeyPem: this.signingKeys.privateKeyPem,
      channelKeyBase64: this.brokerChannelKey,
      payload: {
        action: params.action,
        content: params.content,
        sensitivity: params.sensitivity ?? "internal",
        taskId: params.taskId,
        capabilityToken: params.capabilityToken,
        confidentialBlob,
      },
    });
    return this.broker.mediate(envelope);
  }

  /** Decrypts a broker-blind Field-Level E2EE token addressed specifically to this agent */
  decryptConfidentialField(params: {
    token: string;
    senderId: string;
    taskId?: string;
  }): { ok: true; plaintext: string } | { ok: false; reason: string } {
    return openConfidentialField({
      token: params.token,
      receiverEncryptionPrivateKeyPem: this.encryptionKeys.privateKeyPem,
      senderId: params.senderId,
      receiverId: this.agentId,
      taskId: params.taskId,
    });
  }

  /** Autonomous LLM decision step: decides target peer & action, then sends through broker */
  async decideAndSend(params: {
    task: string;
    availablePeers: Array<{ agentId: string; role: string; tenantId?: string }>;
    behaviorMode?: AgentDecisionRequest["behaviorMode"];
    taskId?: string;
    capabilityToken?: string;
  }): Promise<BrokerDeliveryResult | null> {
    const decision = await this.llm.decide({
      agentId: this.agentId,
      role: this.blueprint.role,
      systemPrompt: this.blueprint.systemPrompt,
      task: params.task,
      availablePeers: params.availablePeers,
      allowedCapabilities: this.blueprint.capabilities,
      behaviorMode: params.behaviorMode,
    });

    if (!decision) {
      return null;
    }

    return this.sendToPeer({
      receiverId: decision.targetAgentId,
      action: decision.action,
      content: decision.content,
      sensitivity: decision.sensitivity,
      taskId: params.taskId,
      capabilityToken: params.capabilityToken,
    });
  }

  receiveWrappedMessage(wrappedPromptContent: string): void {
    this.inbox.push(wrappedPromptContent);
  }
}
