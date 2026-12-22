/**
 * Core type definitions for the Inter-Agent Information Security Layer.
 */

export type TrustLevel = "untrusted" | "standard" | "privileged" | "system";

export type SensitivityLevel = "public" | "internal" | "confidential" | "restricted";

export type RiskSeverity = "low" | "medium" | "high" | "critical";

export interface AgentRegistration {
  agentId: string;
  role: string;
  trustLevel: TrustLevel;
  capabilities: string[];
  publicKeyPem: string;
  /** Optional X25519 public key (PEM) for O(N) scalable ECDH pairwise key derivation */
  encryptionPublicKeyPem?: string;
  /** Optional symmetric key (32 bytes, base64) for AES-256-GCM session encryption */
  sharedKeyBase64?: string;
  /** ABAC: Tenant / organizational isolation boundary (e.g. "tenant-finance") */
  tenantId?: string;
  /** ABAC: Functional department (e.g. "engineering", "finance", "secops") */
  department?: string;
  /** Principal Access Boundary (PAB): Hard ceiling of tenants/namespaces this agent may ever contact */
  allowedTenants?: string[];
}

export interface AgentMessagePayload {
  action: string;
  content: string;
  metadata?: Record<string, unknown>;
  sensitivity: SensitivityLevel;
  /** Optional ReBAC task scope ID tying this message to an active workflow task */
  taskId?: string;
  /** Optional short-lived Ed25519-signed JIT Capability Token bound to (sender, receiver, action, taskId) */
  capabilityToken?: string;
  /**
   * Optional RFC-7516-inspired Field-Level E2EE compact token (ephemeral X25519 + AES-256-GCM).
   * Encrypted directly for the receiver agent so even the Security Broker cannot read its plaintext.
   */
  confidentialBlob?: string;
}

/**
 * Signed & Encrypted Wire Envelope exchanged between AI Agents.
 * Provides Confidentiality (AES-256-GCM), Integrity & Authenticity (Ed25519),
 * and Replay Protection (nonce + timestamp + messageId).
 */
export interface SecureEnvelope {
  version: "1.0";
  messageId: string;
  senderId: string;
  receiverId: string;
  timestamp: string;
  nonce: string;
  action: string;
  sensitivity: SensitivityLevel;
  /** Base64-encoded AES-256-GCM initialization vector (12 bytes) */
  iv: string;
  /** Base64-encoded AES-256-GCM authentication tag (16 bytes) */
  authTag: string;
  /** Base64-encoded ciphertext of serialized AgentMessagePayload */
  ciphertext: string;
  /** Base64-encoded Ed25519 signature over canonical envelope header + ciphertext */
  signature: string;
}

export interface PolicyRule {
  id: string;
  description: string;
  /** Sender agentId or "*" wildcard */
  fromAgent: string;
  /** Receiver agentId or "*" wildcard */
  toAgent: string;
  /** Optional sender role filter for 50-100+ agent RBAC scaling (e.g. "coordinator") */
  fromRole?: string;
  /** Optional receiver role filter for 50-100+ agent RBAC scaling (e.g. "researcher") */
  toRole?: string;
  /** Allowed action names or "*" */
  allowedActions: string[];
  /** Maximum sensitivity level permitted on this channel */
  maxSensitivity: SensitivityLevel;
  /** Actions that require Human-in-the-Loop (HITL) approval before delivery */
  requireHitlActions?: string[];
  /** ABAC: Enforce that sender.tenantId === receiver.tenantId */
  requireSameTenant?: boolean;
  /** ABAC: Enforce that sender.department === receiver.department */
  requireSameDepartment?: boolean;
  /** ReBAC: Require an active ephemeral task-graph relationship tuple for this call */
  requireTaskGrant?: boolean;
  /** JIT: Require a cryptographically bound, short-lived capability token */
  requireJitToken?: boolean;
}

export interface PolicyDecision {
  allowed: boolean;
  requiresHitl: boolean;
  requiresTaskGrant?: boolean;
  requiresJitToken?: boolean;
  denialCategory?: "policy" | "abac" | "pab";
  matchedRuleId?: string;
  reason: string;
}

export interface ContentInspectionResult {
  safe: boolean;
  severity: RiskSeverity;
  injectionFindings: string[];
  dlpFindings: string[];
  sanitizedContent: string;
  wasRedacted: boolean;
}

export interface HitlRequest {
  requestId: string;
  senderId: string;
  receiverId: string;
  action: string;
  summary: string;
  reason: string;
  createdAt: string;
}

export interface HitlDecision {
  requestId: string;
  approved: boolean;
  decidedBy: string;
  decidedAt: string;
  reason?: string;
}

export type AuditOutcome =
  | "delivered"
  | "delivered_redacted"
  | "blocked_json_security"
  | "blocked_crypto"
  | "blocked_replay"
  | "blocked_policy"
  | "blocked_abac"
  | "blocked_pab"
  | "blocked_rebac"
  | "blocked_jit_token"
  | "blocked_quarantined"
  | "blocked_rate_limit"
  | "blocked_injection"
  | "blocked_hitl_denied"
  | "blocked_hitl_timeout"
  | "hitl_approved"
  // ── Central Security Middleware Pipeline outcomes ──
  | "pipeline_allowed"
  | "pipeline_redacted"
  | "blocked_ingress"
  | "blocked_llm_io"
  | "blocked_plan_schema"
  | "blocked_tool"
  | "blocked_tool_result"
  | "blocked_egress"
  | "blocked_taint"
  | "blocked_middleware_error"
  | "task_aborted";

export interface AuditEntry {
  id: string;
  timestamp: string;
  messageId: string;
  senderId: string;
  receiverId: string;
  action: string;
  outcome: AuditOutcome;
  details: string;
  previousHash: string;
  hash: string;
}

export interface BrokerDeliveryResult {
  delivered: boolean;
  outcome: AuditOutcome;
  messageId: string;
  reason: string;
  payload?: AgentMessagePayload;
  wrappedPromptContent?: string;
  inspection?: ContentInspectionResult;
  hitlDecision?: HitlDecision;
}
