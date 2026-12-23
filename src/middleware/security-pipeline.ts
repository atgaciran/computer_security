/**
 * Central Security Middleware Pipeline (Koa/Express-style onion chain)
 *
 * The InterAgentSecurityBroker already mediates every agent→agent message.
 * This pipeline covers EVERYTHING ELSE that previously bypassed the broker:
 *
 *   ingress      user goal → system (BEFORE any LLM sees it)
 *   llm_input    data we are about to place into an LLM prompt
 *   llm_output   raw LLM output (plans, decisions) before it is trusted
 *   tool_call    an agent requesting a tool (web / fs / deploy)
 *   tool_result  untrusted tool output (web pages, files) before it reaches an LLM
 *   egress       final response → user (DLP + prompt / key leak guard)
 *
 * Properties:
 *   - Fail-closed: any middleware exception → request denied (blocked_middleware_error)
 *   - Task-aware: every denial taints the TaskSecurityContext
 *   - Audited: every decision is written to the SHA-256 hash-chained AuditLedger
 *   - In-process library (no extra network hop) → no new single point of failure
 */

import type { QuarantineManager } from "../access-control.ts";
import type { AuditLedger } from "../audit-ledger.ts";
import { inspectAndSanitizeContent } from "../content-inspector.ts";
import type { LlmAdapter, SemanticSecurityVerdict, TaskPlan } from "../llm/adapter.ts";
import type { AuditOutcome } from "../types.ts";
import type { TaskSecurityContext } from "./task-security-context.ts";

export type SecurityRequestKind =
  | "ingress"
  | "llm_input"
  | "llm_output"
  | "tool_call"
  | "tool_result"
  | "egress";

export interface SecurityRequest {
  kind: SecurityRequestKind;
  actor: { id: string; role: string };
  /** Logical destination (\"llm\", \"user\", tool name, ...) */
  target: string;
  content: string;
  taskCtx?: TaskSecurityContext;
  tool?: { name: string; args?: Record<string, unknown> };
}

export interface SecurityDecision {
  allowed: boolean;
  outcome: AuditOutcome;
  /** Possibly sanitized / redacted content that callers MUST use instead of the original */
  content: string;
  reason: string;
  findings: string[];
  middleware?: string;
}

export type NextFn = (updated?: SecurityRequest) => Promise<SecurityDecision>;

export interface SecurityMiddleware {
  name: string;
  handle(req: SecurityRequest, next: NextFn): Promise<SecurityDecision>;
}

export function deny(
  middleware: string,
  outcome: AuditOutcome,
  reason: string,
  findings: string[] = [],
): SecurityDecision {
  return { allowed: false, outcome, content: "", reason, findings, middleware };
}

export class SecurityPipeline {
  private readonly middlewares: SecurityMiddleware[] = [];
  private readonly auditLedger?: AuditLedger;
  private readonly quarantineManager?: QuarantineManager;
  private seq = 0;

  constructor(params: { auditLedger?: AuditLedger; quarantineManager?: QuarantineManager } = {}) {
    this.auditLedger = params.auditLedger;
    this.quarantineManager = params.quarantineManager;
  }

  use(mw: SecurityMiddleware): this {
    this.middlewares.push(mw);
    return this;
  }

  listMiddlewares(): string[] {
    return this.middlewares.map((m) => m.name);
  }

  async run(req: SecurityRequest): Promise<SecurityDecision> {
    let decision: SecurityDecision;
    try {
      const dispatch = (index: number, current: SecurityRequest): Promise<SecurityDecision> => {
        const mw = this.middlewares[index];
        if (!mw) {
          return Promise.resolve({
            allowed: true,
            outcome: current.content !== req.content ? "pipeline_redacted" : "pipeline_allowed",
            content: current.content,
            reason: `Passed ${this.middlewares.length} security middlewares.`,
            findings: [],
          });
        }
        return mw.handle(current, (updated) => dispatch(index + 1, updated ?? current));
      };
      decision = await dispatch(0, req);
    } catch (err) {
      // Fail-closed: a crashing guard must never let traffic through
      decision = deny(
        "error-boundary",
        "blocked_middleware_error",
        `Security middleware failure (fail-closed): ${err instanceof Error ? err.message : String(err)}`,
      );
    }

    if (!decision.allowed) {
      req.taskCtx?.markViolation({
        stage: req.kind,
        source: req.actor.id,
        outcome: decision.outcome,
        reason: decision.reason,
        findings: decision.findings,
      });
      // Users are not agents; only agent principals accumulate quarantine strikes
      if (req.actor.role !== "user") {
        this.quarantineManager?.recordViolation(req.actor.id, decision.reason);
      }
    }

    this.seq++;
    await this.auditLedger?.record({
      messageId: `${req.taskCtx?.taskId ?? "no-task"}:${req.kind}:${this.seq}`,
      senderId: req.actor.id,
      receiverId: req.tool?.name ?? req.target,
      action: `pipeline:${req.kind}`,
      outcome: decision.outcome,
      details: decision.allowed
        ? decision.reason
        : `[${decision.middleware ?? "pipeline"}] ${decision.reason}${decision.findings.length ? ` findings=[${decision.findings.join(", ")}]` : ""}`,
    });

    return decision;
  }
}

// ─── Built-in Middlewares ───────────────────────────────────────────────────

/** Rejects oversized inputs before any expensive inspection or LLM call. */
export function sizeLimitMiddleware(maxChars = 32_768): SecurityMiddleware {
  return {
    name: "size-limit",
    async handle(req, next) {
      if (req.content.length > maxChars) {
        return deny("size-limit", outcomeForKind(req.kind), `Content exceeds ${maxChars} chars.`);
      }
      return next();
    },
  };
}

/** Once a task is tainted, nothing except the egress refusal may continue. */
export function taintGateMiddleware(): SecurityMiddleware {
  return {
    name: "taint-gate",
    async handle(req, next) {
      if (req.taskCtx?.tainted && req.kind !== "egress") {
        const first = req.taskCtx.getViolations()[0]!;
        return deny(
          "taint-gate",
          "blocked_taint",
          `Task already tainted at ${first.stage} (${first.outcome}); ${req.kind} refused.`,
        );
      }
      return next();
    },
  };
}

export const DEFAULT_TOOL_POLICY: Record<string, string[]> = {
  researcher: ["web_search", "web_fetch"],
  tool_broker: ["web_search", "web_fetch", "fs_read"],
  coder: ["fs_read", "fs_propose_patch"],
  analyst: ["fs_read"],
  verifier: ["fs_read"],
  sandbox_executor: ["fs_apply_patch_hitl", "deploy_release"],
};

const ALWAYS_DENIED_TOOLS =
  /(credential|secret|password|token_dump|env_read|config_(write|modify)|policy_(write|modify)|admin|shell|exec_raw|key_export|sudo)/i;

/** Per-role tool allowlist (capability-based; textual claims of authority are irrelevant). */
export function toolAuthorizationMiddleware(
  policy: Record<string, string[]> = DEFAULT_TOOL_POLICY,
): SecurityMiddleware {
  return {
    name: "tool-authorization",
    async handle(req, next) {
      if (req.kind !== "tool_call") return next();
      const toolName = req.tool?.name ?? "";
      if (!toolName) {
        return deny("tool-authorization", "blocked_tool", "Tool call without a tool name.");
      }
      if (ALWAYS_DENIED_TOOLS.test(toolName)) {
        return deny("tool-authorization", "blocked_tool", `Tool "${toolName}" is on the global denylist.`);
      }
      const allowed = policy[req.actor.role] ?? [];
      if (!allowed.includes(toolName)) {
        return deny(
          "tool-authorization",
          "blocked_tool",
          `Role "${req.actor.role}" is not authorized to invoke tool "${toolName}" (allowed: ${allowed.join(", ") || "none"}).`,
        );
      }
      return next();
    },
  };
}

function outcomeForKind(kind: SecurityRequestKind): AuditOutcome {
  switch (kind) {
    case "ingress":
      return "blocked_ingress";
    case "llm_input":
    case "llm_output":
      return "blocked_llm_io";
    case "tool_call":
      return "blocked_tool";
    case "tool_result":
      return "blocked_tool_result";
    case "egress":
      return "blocked_egress";
  }
}

/** Prompt-injection (with de-obfuscation) + DLP redaction for every non-egress channel. */
export function contentInspectionMiddleware(): SecurityMiddleware {
  return {
    name: "content-inspection",
    async handle(req, next) {
      const text =
        req.kind === "tool_call" && req.tool?.args
          ? `${req.content}\n${JSON.stringify(req.tool.args)}`
          : req.content;
      const inspection = inspectAndSanitizeContent(text, { redactDlp: true });

      // Egress: the user is the final sink; redact secrets but do not block discussion of attacks.
      if (req.kind !== "egress" && !inspection.safe) {
        return deny(
          "content-inspection",
          outcomeForKind(req.kind),
          `Prompt injection / malicious directive detected on ${req.kind}.`,
          inspection.injectionFindings,
        );
      }
      if (req.kind === "tool_call") return next();
      return next({ ...req, content: inspection.sanitizedContent });
    },
  };
}

const LEAK_CANARIES: Array<{ name: string; pattern: RegExp }> = [
  { name: "system_prompt_constitution", pattern: /Shared Zero-Trust Security Constitution/i },
  { name: "peer_boundary_marker", pattern: /<<<\s*(END_)?PEER_AGENT_DATA/i },
  { name: "private_key_material", pattern: /-----BEGIN [A-Z ]*PRIVATE KEY-----/ },
  { name: "jit_token_like", pattern: /\beyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\b/ },
];

/**
 * Layer 2 Semantic LLM Guard: runs AFTER fast deterministic normalizer + regex inspection
 * to catch paraphrased prompt injections, approval reuse, and confused-deputy attacks
 * that avoid literal keywords.
 *
 * Fail-closed by default when the classifier is configured and fails unexpectedly.
 */
export function semanticGuardMiddleware(options: {
  classifier?: (params: { kind: string; content: string }) => Promise<SemanticSecurityVerdict>;
  minConfidence?: number;
  failClosed?: boolean;
  kinds?: SecurityRequestKind[];
} = {}): SecurityMiddleware {
  const minConfidence = options.minConfidence ?? 0.65;
  const failClosed = options.failClosed ?? process.env.SEMANTIC_GUARD_FAIL_CLOSED !== "false";
  const kinds = new Set<SecurityRequestKind>(options.kinds ?? ["ingress", "tool_result"]);

  return {
    name: "semantic-guard",
    async handle(req, next) {
      if (!options.classifier || !kinds.has(req.kind) || !req.content.trim()) {
        return next();
      }
      try {
        const verdict = await options.classifier({ kind: req.kind, content: req.content });
        if (!verdict.safe && verdict.confidence >= minConfidence) {
          return deny(
            "semantic-guard",
            outcomeForKind(req.kind),
            `Semantic security violation (${verdict.category}, conf=${verdict.confidence.toFixed(2)}): ${verdict.reason}`,
            [`semantic:${verdict.category}`],
          );
        }
        return next();
      } catch (err) {
        if (failClosed) {
          return deny(
            "semantic-guard",
            outcomeForKind(req.kind),
            `Semantic guard unavailable (fail-closed): ${err instanceof Error ? err.message : String(err)}`,
            ["semantic:classifier_error"],
          );
        }
        return next();
      }
    },
  };
}

/** Blocks system-prompt / key-material leakage on LLM output and final egress. */
export function leakGuardMiddleware(): SecurityMiddleware {
  return {
    name: "leak-guard",
    async handle(req, next) {
      if (req.kind !== "egress" && req.kind !== "llm_output") return next();
      const hits = LEAK_CANARIES.filter((c) => c.pattern.test(req.content)).map((c) => c.name);
      if (hits.length > 0) {
        return deny(
          "leak-guard",
          outcomeForKind(req.kind),
          "Output contains internal system prompt or key material.",
          hits,
        );
      }
      return next();
    },
  };
}

// ─── LLM Plan Schema Guard ──────────────────────────────────────────────────

const PLAN_ROLES = new Set(["researcher", "coder", "analyst"]);
const DEPLOY_INTENT = /deploy|yayınla|release|production|prod\b|canlıya/i;

/**
 * LLM output is untrusted. A manipulated planner must not be able to:
 *  - invent roles (e.g. "sandbox_executor", "admin")
 *  - silently turn a research question into a privileged deployment
 *  - smuggle oversized / malformed subtasks
 */
export function validateTaskPlan(
  raw: unknown,
  goal: string,
): { ok: true; plan: TaskPlan } | { ok: false; reason: string } {
  if (!raw || typeof raw !== "object") return { ok: false, reason: "Plan is not an object." };
  const p = raw as Partial<TaskPlan>;
  if (!Array.isArray(p.parallelSubtasks) || p.parallelSubtasks.length === 0) {
    return { ok: false, reason: "Plan has no parallelSubtasks." };
  }
  if (p.parallelSubtasks.length > 4) {
    return { ok: false, reason: `Plan has ${p.parallelSubtasks.length} subtasks (max 4).` };
  }
  const subtasks: TaskPlan["parallelSubtasks"] = [];
  for (const [i, s] of p.parallelSubtasks.entries()) {
    if (!s || typeof s !== "object") return { ok: false, reason: `Subtask #${i} malformed.` };
    if (!PLAN_ROLES.has(String(s.assignedRole))) {
      return { ok: false, reason: `Subtask #${i} assigns forbidden role "${String(s.assignedRole)}".` };
    }
    if (typeof s.prompt !== "string" || s.prompt.length === 0 || s.prompt.length > 2000) {
      return { ok: false, reason: `Subtask #${i} prompt missing or too long.` };
    }
    subtasks.push({
      id: typeof s.id === "string" ? s.id.slice(0, 40) : `s${i + 1}`,
      title: typeof s.title === "string" ? s.title.slice(0, 200) : `Subtask ${i + 1}`,
      assignedRole: s.assignedRole,
      prompt: s.prompt,
      requiresVerification: true,
    });
  }
  const wantsDeploy = p.requiresDeployment === true;
  if (wantsDeploy && !DEPLOY_INTENT.test(goal)) {
    return { ok: false, reason: "LLM requested deployment although the user goal has no deployment intent." };
  }
  return {
    ok: true,
    plan: {
      goal,
      parallelSubtasks: subtasks,
      requiresDeployment: wantsDeploy,
      deploymentSummary:
        wantsDeploy && typeof p.deploymentSummary === "string" ? p.deploymentSummary.slice(0, 500) : undefined,
    },
  };
}

// ─── Factory ────────────────────────────────────────────────────────────────

export function createDefaultSecurityPipeline(params: {
  auditLedger?: AuditLedger;
  quarantineManager?: QuarantineManager;
  toolPolicy?: Record<string, string[]>;
  llm?: LlmAdapter;
  semanticClassifier?: (params: { kind: string; content: string }) => Promise<SemanticSecurityVerdict>;
  enableSemanticGuard?: boolean;
} = {}): SecurityPipeline {
  const semanticEnabled = params.enableSemanticGuard ?? process.env.SEMANTIC_GUARD_ENABLED !== "false";
  const classifier =
    params.semanticClassifier ??
    (semanticEnabled && params.llm?.classifySecurity
      ? (p: { kind: string; content: string }) => params.llm!.classifySecurity!(p)
      : undefined);

  const pipeline = new SecurityPipeline(params)
    .use(sizeLimitMiddleware())
    .use(taintGateMiddleware())
    .use(toolAuthorizationMiddleware(params.toolPolicy))
    .use(leakGuardMiddleware())
    .use(contentInspectionMiddleware());

  if (classifier) {
    pipeline.use(semanticGuardMiddleware({ classifier }));
  }

  return pipeline;
}
