/**
 * Layer 4: Human-in-the-Loop (HITL) Escalation Gate
 *
 * Adapted from OpenClaw's SecurityOrchestrator for inter-agent workflows:
 * - Suspends high-risk inter-agent requests via async/await Promise
 * - Fail-safe automatic denial on timeout
 * - Emits "hitl-requested" and "hitl-resolved" events so Telegram / Web UI / CLI handlers can subscribe
 */

import { EventEmitter } from "node:events";
import { randomUUID } from "node:crypto";
import type { HitlDecision, HitlRequest } from "./types.ts";

interface PendingHitlEntry {
  request: HitlRequest;
  resolve: (decision: HitlDecision) => void;
  timer: ReturnType<typeof setTimeout>;
}

export class HitlGate extends EventEmitter {
  private readonly pending: Map<string, PendingHitlEntry> = new Map();
  private timeoutMs: number;

  constructor(timeoutMs = 120_000) {
    super();
    this.timeoutMs = timeoutMs;
  }

  setTimeoutMs(ms: number): void {
    this.timeoutMs = ms;
  }

  requestApproval(params: {
    senderId: string;
    receiverId: string;
    action: string;
    summary: string;
    reason: string;
  }): Promise<HitlDecision> {
    const request: HitlRequest = {
      requestId: randomUUID(),
      senderId: params.senderId,
      receiverId: params.receiverId,
      action: params.action,
      summary: params.summary,
      reason: params.reason,
      createdAt: new Date().toISOString(),
    };

    return new Promise<HitlDecision>((resolve) => {
      const timer = setTimeout(() => {
        if (!this.pending.has(request.requestId)) {
          return;
        }
        this.pending.delete(request.requestId);
        const decision: HitlDecision = {
          requestId: request.requestId,
          approved: false,
          decidedBy: "timeout",
          decidedAt: new Date().toISOString(),
          reason: `Auto-denied after ${this.timeoutMs}ms without human confirmation.`,
        };
        this.emit("hitl-resolved", decision);
        resolve(decision);
      }, this.timeoutMs);

      this.pending.set(request.requestId, { request, resolve, timer });
      this.emit("hitl-requested", request);
    });
  }

  resolveApproval(
    requestId: string,
    approved: boolean,
    decidedBy: string,
    reason?: string,
  ): boolean {
    const entry = this.pending.get(requestId);
    if (!entry) {
      return false;
    }

    clearTimeout(entry.timer);
    this.pending.delete(requestId);

    const decision: HitlDecision = {
      requestId,
      approved,
      decidedBy,
      decidedAt: new Date().toISOString(),
      reason,
    };

    this.emit("hitl-resolved", decision);
    entry.resolve(decision);
    return true;
  }

  getPendingCount(): number {
    return this.pending.size;
  }

  getPendingRequests(): HitlRequest[] {
    return Array.from(this.pending.values()).map((entry) => entry.request);
  }

  getTimeoutMs(): number {
    return this.timeoutMs;
  }
}
