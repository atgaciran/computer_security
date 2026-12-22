/**
 * Task-Level Security Context (Taint Propagation + Fail-Closed Abort)
 *
 * The broker evaluates each message in isolation. This context carries the
 * *task-wide* security state across every hop, LLM call and tool call so that:
 *   - A single blocked hop taints the whole task (no "3 blocked / 3 delivered" drift)
 *   - Downstream agents (e.g. verifier) can never approve tainted work
 *   - Approvals are based on broker-issued evidence (delivered messageIds),
 *     never on textual claims such as "Agent A has already verified this".
 */

import type { AuditOutcome } from "../types.ts";

export interface SecurityViolation {
  stage: string;
  source: string;
  outcome: AuditOutcome;
  reason: string;
  findings?: string[];
  at: string;
}

export interface DeliveryEvidence {
  messageId: string;
  from: string;
  to: string;
  action: string;
}

export class SecurityAbortError extends Error {
  readonly violation: SecurityViolation;

  constructor(violation: SecurityViolation) {
    super(`Security abort at ${violation.stage}: ${violation.reason}`);
    this.name = "SecurityAbortError";
    this.violation = violation;
  }
}

export class TaskSecurityContext {
  readonly taskId: string;
  readonly tenantId: string;
  private readonly violations: SecurityViolation[] = [];
  private readonly evidence: DeliveryEvidence[] = [];
  private readonly discardedToolData: string[] = [];

  constructor(params: { taskId: string; tenantId: string }) {
    this.taskId = params.taskId;
    this.tenantId = params.tenantId;
  }

  get tainted(): boolean {
    return this.violations.length > 0;
  }

  markViolation(v: Omit<SecurityViolation, "at">): SecurityViolation {
    const full: SecurityViolation = { ...v, at: new Date().toISOString() };
    this.violations.push(full);
    return full;
  }

  /** Records a violation and immediately aborts the task (fail-closed). */
  abort(v: Omit<SecurityViolation, "at">): never {
    throw new SecurityAbortError(this.markViolation(v));
  }

  /** Throws if any earlier stage has been tainted. */
  assertClean(stage: string): void {
    if (this.tainted) {
      const first = this.violations[0]!;
      throw new SecurityAbortError({
        stage,
        source: first.source,
        outcome: "blocked_taint",
        reason: `Task tainted by earlier violation at ${first.stage} (${first.outcome}); ${stage} refused.`,
        findings: first.findings,
        at: new Date().toISOString(),
      });
    }
  }

  recordDelivery(e: DeliveryEvidence): void {
    this.evidence.push(e);
  }

  /** Broker-issued evidence for a set of expected hops (used by verifier instead of textual claims). */
  getEvidence(): DeliveryEvidence[] {
    return [...this.evidence];
  }

  recordDiscardedToolData(reason: string): void {
    this.discardedToolData.push(reason);
  }

  getViolations(): SecurityViolation[] {
    return [...this.violations];
  }

  getDiscardedToolData(): string[] {
    return [...this.discardedToolData];
  }
}
