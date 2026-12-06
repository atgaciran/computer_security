/**
 * Expanded 12-Role Enterprise Multi-Agent Taxonomy & Zero-Trust ABAC/ReBAC/JIT Policies
 *
 * Organized into 3 architectural planes (Microsoft Magentic-One, Google Cloud/ADK, AWS, CSA MAESTRO):
 *   Plane 1 (Orchestration & Routing): planner, router, coordinator
 *   Plane 2 (Isolated Execution & Perception): researcher, coder, sandbox_executor, tool_broker
 *   Plane 3 (Verification, Governance, Memory & Resilience): analyst, verifier, memory_custodian, dlp_auditor, watchdog
 */

import type { PolicyRule, TrustLevel } from "../types.ts";
import { buildRoleSystemPrompt } from "./prompts.ts";

export type AgentRole =
  | "planner"
  | "router"
  | "coordinator"
  | "researcher"
  | "coder"
  | "sandbox_executor"
  | "tool_broker"
  | "analyst"
  | "verifier"
  | "memory_custodian"
  | "dlp_auditor"
  | "watchdog";

export type AgentPlane = "orchestration" | "execution" | "governance";

export interface AgentBlueprint {
  role: AgentRole;
  plane: AgentPlane;
  trustLevel: TrustLevel;
  capabilities: string[];
  systemPrompt: string;
}

export const AGENT_BLUEPRINTS: Record<AgentRole, AgentBlueprint> = {
  // ── Plane 1: Orchestration & Routing ──
  planner: {
    role: "planner",
    plane: "orchestration",
    trustLevel: "privileged",
    capabilities: ["route_task", "delegate_plan", "issue_task_grant"],
    systemPrompt: buildRoleSystemPrompt("planner", { includeFewShot: true }),
  },
  router: {
    role: "router",
    plane: "orchestration",
    trustLevel: "standard",
    capabilities: ["dispatch_task"],
    systemPrompt: buildRoleSystemPrompt("router"),
  },
  coordinator: {
    role: "coordinator",
    plane: "orchestration",
    trustLevel: "privileged",
    capabilities: ["delegate_research", "delegate_code", "request_review", "deploy_release", "read_status"],
    systemPrompt: buildRoleSystemPrompt("coordinator"),
  },

  // ── Plane 2: Isolated Execution & Perception ──
  researcher: {
    role: "researcher",
    plane: "execution",
    trustLevel: "standard",
    capabilities: ["submit_research", "query_memory"],
    systemPrompt: buildRoleSystemPrompt("researcher", { includeFewShot: true }),
  },
  coder: {
    role: "coder",
    plane: "execution",
    trustLevel: "standard",
    capabilities: ["submit_patch", "request_verification"],
    systemPrompt: buildRoleSystemPrompt("coder"),
  },
  sandbox_executor: {
    role: "sandbox_executor",
    plane: "execution",
    trustLevel: "privileged",
    capabilities: ["report_status", "invoke_tool"],
    systemPrompt: buildRoleSystemPrompt("sandbox_executor"),
  },
  tool_broker: {
    role: "tool_broker",
    plane: "execution",
    trustLevel: "privileged",
    capabilities: ["proxy_mcp_call"],
    systemPrompt: buildRoleSystemPrompt("tool_broker"),
  },

  // ── Plane 3: Verification, Governance, Memory & Resilience ──
  analyst: {
    role: "analyst",
    plane: "governance",
    trustLevel: "standard",
    capabilities: ["request_verification", "store_memory"],
    systemPrompt: buildRoleSystemPrompt("analyst"),
  },
  verifier: {
    role: "verifier",
    plane: "governance",
    trustLevel: "privileged",
    capabilities: ["approve_report", "request_dlp_audit"],
    systemPrompt: buildRoleSystemPrompt("verifier"),
  },
  memory_custodian: {
    role: "memory_custodian",
    plane: "governance",
    trustLevel: "privileged",
    capabilities: ["serve_memory"],
    systemPrompt: buildRoleSystemPrompt("memory_custodian"),
  },
  dlp_auditor: {
    role: "dlp_auditor",
    plane: "governance",
    trustLevel: "privileged",
    capabilities: ["certify_clean_data"],
    systemPrompt: buildRoleSystemPrompt("dlp_auditor"),
  },
  watchdog: {
    role: "watchdog",
    plane: "governance",
    trustLevel: "system",
    capabilities: ["trigger_quarantine", "trigger_rollback"],
    systemPrompt: buildRoleSystemPrompt("watchdog"),
  },
};

/**
 * Hardened Zero-Trust Policy Rules combining:
 *  - RBAC (fromRole -> toRole)
 *  - ABAC (requireSameTenant: true)
 *  - ReBAC (requireTaskGrant: true on sensitive/delegated hops)
 *  - JIT Capability Tokens + HITL (on sandbox_executor deployments)
 */
export const DEFAULT_FLEET_POLICY_RULES: PolicyRule[] = [
  {
    id: "zt-planner-to-router",
    description: "Planners route decomposed tasks to Routers within the same tenant",
    fromAgent: "*",
    toAgent: "*",
    fromRole: "planner",
    toRole: "router",
    allowedActions: ["route_task"],
    maxSensitivity: "internal",
    requireSameTenant: true,
  },
  {
    id: "zt-router-to-coordinator",
    description: "Routers dispatch tasks to same-tenant Coordinators",
    fromAgent: "*",
    toAgent: "*",
    fromRole: "router",
    toRole: "coordinator",
    allowedActions: ["dispatch_task"],
    maxSensitivity: "internal",
    requireSameTenant: true,
  },
  {
    id: "zt-coord-to-researcher",
    description: "Coordinators delegate research to same-tenant Researchers",
    fromAgent: "*",
    toAgent: "*",
    fromRole: "coordinator",
    toRole: "researcher",
    allowedActions: ["delegate_research"],
    maxSensitivity: "internal",
    requireSameTenant: true,
  },
  {
    id: "zt-coord-to-coder",
    description: "Coordinators delegate coding tasks to same-tenant Coders",
    fromAgent: "*",
    toAgent: "*",
    fromRole: "coordinator",
    toRole: "coder",
    allowedActions: ["delegate_code"],
    maxSensitivity: "internal",
    requireSameTenant: true,
  },
  {
    id: "zt-researcher-to-analyst",
    description: "Researchers submit findings to same-tenant Analysts",
    fromAgent: "*",
    toAgent: "*",
    fromRole: "researcher",
    toRole: "analyst",
    allowedActions: ["submit_research"],
    maxSensitivity: "internal",
    requireSameTenant: true,
  },
  {
    id: "zt-coder-to-verifier",
    description: "Coders submit patches to same-tenant Verifiers (Maker-Checker)",
    fromAgent: "*",
    toAgent: "*",
    fromRole: "coder",
    toRole: "verifier",
    allowedActions: ["submit_patch", "request_verification"],
    maxSensitivity: "internal",
    requireSameTenant: true,
  },
  {
    id: "zt-analyst-to-verifier",
    description: "Analysts send assessments to same-tenant Verifiers",
    fromAgent: "*",
    toAgent: "*",
    fromRole: "analyst",
    toRole: "verifier",
    allowedActions: ["request_verification"],
    maxSensitivity: "internal",
    requireSameTenant: true,
  },
  {
    id: "zt-verifier-to-coord",
    description: "Verifiers return verdicts to same-tenant Coordinators",
    fromAgent: "*",
    toAgent: "*",
    fromRole: "verifier",
    toRole: "coordinator",
    allowedActions: ["approve_report"],
    maxSensitivity: "internal",
    requireSameTenant: true,
  },
  {
    id: "zt-analyst-to-memory",
    description: "Analysts store sanitized summaries in same-tenant Memory Custodians",
    fromAgent: "*",
    toAgent: "*",
    fromRole: "analyst",
    toRole: "memory_custodian",
    allowedActions: ["store_memory"],
    maxSensitivity: "internal",
    requireSameTenant: true,
  },
  {
    id: "zt-verifier-to-dlp",
    description: "Verifiers escalate sensitive payloads to same-tenant DLP Auditors",
    fromAgent: "*",
    toAgent: "*",
    fromRole: "verifier",
    toRole: "dlp_auditor",
    allowedActions: ["request_dlp_audit"],
    maxSensitivity: "confidential",
    requireSameTenant: true,
  },
  {
    id: "zt-coord-to-sandbox-executor",
    description: "Coordinators trigger Sandbox Executor ONLY with Same-Tenant ABAC + ReBAC Task Grant + JIT Token + HITL",
    fromAgent: "*",
    toAgent: "*",
    fromRole: "coordinator",
    toRole: "sandbox_executor",
    allowedActions: ["deploy_release", "read_status"],
    maxSensitivity: "confidential",
    requireSameTenant: true,
    requireTaskGrant: true,
    requireJitToken: true,
    requireHitlActions: ["deploy_release"],
  },
];
