/**
 * Layer 2: Zero-Trust Capability Policy Engine & Sliding-Window Rate Limiter
 *
 * Default-Deny architecture: Agent A can only invoke a specific action on Agent B
 * if an explicit policy rule grants it, the sender holds the required capability,
 * and the message sensitivity does not exceed the channel's clearance level.
 */

import type {
  AgentRegistration,
  PolicyDecision,
  PolicyRule,
  SensitivityLevel,
} from "./types.ts";

const SENSITIVITY_RANK: Record<SensitivityLevel, number> = {
  public: 0,
  internal: 1,
  confidential: 2,
  restricted: 3,
};

export class PolicyEngine {
  private readonly rules: PolicyRule[] = [];

  constructor(initialRules: PolicyRule[] = []) {
    this.rules.push(...initialRules);
  }

  addRule(rule: PolicyRule): void {
    this.rules.push(rule);
  }

  evaluate(params: {
    sender: AgentRegistration;
    receiver: AgentRegistration;
    action: string;
    sensitivity: SensitivityLevel;
  }): PolicyDecision {
    const { sender, receiver, action, sensitivity } = params;

    // 0. Principal Access Boundary (PAB): Hard egress boundary attached to sender identity
    if (
      sender.allowedTenants &&
      sender.allowedTenants.length > 0 &&
      receiver.tenantId &&
      !sender.allowedTenants.includes("*") &&
      !sender.allowedTenants.includes(receiver.tenantId)
    ) {
      return {
        allowed: false,
        requiresHitl: false,
        denialCategory: "pab",
        reason: `PAB hard boundary violation: "${sender.agentId}" cannot cross into tenant "${receiver.tenantId}" (allowed: [${sender.allowedTenants.join(", ")}]).`,
      };
    }

    // 1. Sender capability check (Principle of Least Privilege)
    const hasCapability =
      sender.capabilities.includes("*") || sender.capabilities.includes(action);
    if (!hasCapability) {
      return {
        allowed: false,
        requiresHitl: false,
        denialCategory: "policy",
        reason: `Agent "${sender.agentId}" lacks capability "${action}".`,
      };
    }

    // 2. Policy rule lookup (Default Deny — RBAC + ABAC attributes)
    for (const rule of this.rules) {
      const fromMatch = rule.fromAgent === "*" || rule.fromAgent === sender.agentId;
      const toMatch = rule.toAgent === "*" || rule.toAgent === receiver.agentId;
      const fromRoleMatch = !rule.fromRole || rule.fromRole === "*" || rule.fromRole === sender.role;
      const toRoleMatch = !rule.toRole || rule.toRole === "*" || rule.toRole === receiver.role;
      const actionMatch =
        rule.allowedActions.includes("*") || rule.allowedActions.includes(action);

      if (!fromMatch || !toMatch || !fromRoleMatch || !toRoleMatch || !actionMatch) {
        continue;
      }

      // ABAC: Tenant isolation check
      if (rule.requireSameTenant && sender.tenantId !== receiver.tenantId) {
        return {
          allowed: false,
          requiresHitl: false,
          denialCategory: "abac",
          matchedRuleId: rule.id,
          reason: `ABAC tenant isolation blocked cross-tenant call ("${sender.tenantId ?? "none"}" -> "${receiver.tenantId ?? "none"}") under rule "${rule.id}".`,
        };
      }

      // ABAC: Department isolation check
      if (rule.requireSameDepartment && sender.department !== receiver.department) {
        return {
          allowed: false,
          requiresHitl: false,
          denialCategory: "abac",
          matchedRuleId: rule.id,
          reason: `ABAC department isolation blocked cross-department call ("${sender.department ?? "none"}" -> "${receiver.department ?? "none"}") under rule "${rule.id}".`,
        };
      }

      if (SENSITIVITY_RANK[sensitivity] > SENSITIVITY_RANK[rule.maxSensitivity]) {
        return {
          allowed: false,
          requiresHitl: false,
          denialCategory: "policy",
          matchedRuleId: rule.id,
          reason: `Sensitivity "${sensitivity}" exceeds channel maximum "${rule.maxSensitivity}" (rule: ${rule.id}).`,
        };
      }

      const requiresHitl = Boolean(rule.requireHitlActions?.includes(action));
      return {
        allowed: true,
        requiresHitl,
        requiresTaskGrant: Boolean(rule.requireTaskGrant),
        requiresJitToken: Boolean(rule.requireJitToken),
        matchedRuleId: rule.id,
        reason: requiresHitl
          ? `Allowed by rule "${rule.id}" with mandatory HITL escalation.`
          : `Allowed by rule "${rule.id}".`,
      };
    }

    return {
      allowed: false,
      requiresHitl: false,
      denialCategory: "policy",
      reason: `Default-deny: no policy rule permits "${sender.agentId}" -> "${receiver.agentId}" for action "${action}".`,
    };
  }
}

/**
 * Sliding-Window Rate Limiter per Agent (prevents runaway loops / DoS between agents).
 */
export class AgentRateLimiter {
  private readonly maxPerMinute: number;
  private readonly windows: Map<string, number[]> = new Map();

  constructor(maxPerMinute = 60) {
    this.maxPerMinute = maxPerMinute;
  }

  allow(agentId: string, nowMs = Date.now()): { allowed: boolean; remaining: number } {
    const windowMs = 60_000;
    const timestamps = (this.windows.get(agentId) ?? []).filter(
      (ts) => nowMs - ts < windowMs,
    );

    if (timestamps.length >= this.maxPerMinute) {
      this.windows.set(agentId, timestamps);
      return { allowed: false, remaining: 0 };
    }

    timestamps.push(nowMs);
    this.windows.set(agentId, timestamps);
    return { allowed: true, remaining: this.maxPerMinute - timestamps.length };
  }
}
