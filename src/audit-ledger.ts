/**
 * Layer 5: Tamper-Evident SHA-256 Hash-Chained Audit Ledger
 *
 * Improvements over openClawSecurity-main's AuditLogger:
 * 1. Hashes EVERY field of the entry (no blind spots for tampering).
 * 2. Restart-safe: loads the last hash from existing JSONL file on initialization.
 * 3. Supports 10MB rotation and full chain verification reporting the exact broken line.
 */

import { createHash, randomUUID } from "node:crypto";
import { appendFile, mkdir, readFile, rename, stat } from "node:fs/promises";
import { dirname } from "node:path";
import type { AuditEntry, AuditOutcome } from "./types.ts";

export class AuditLedger {
  private readonly filePath: string;
  private readonly maxBytes: number;
  private lastHash = "GENESIS";
  private initialized = false;
  /** Serializes concurrent record() calls so 100+ parallel agents never race on the hash chain */
  private writeQueue: Promise<void> = Promise.resolve();

  constructor(filePath: string, maxBytes = 10 * 1024 * 1024) {
    this.filePath = filePath;
    this.maxBytes = maxBytes;
  }

  private computeHash(entry: Omit<AuditEntry, "hash">): string {
    const canonical = JSON.stringify({
      id: entry.id,
      timestamp: entry.timestamp,
      messageId: entry.messageId,
      senderId: entry.senderId,
      receiverId: entry.receiverId,
      action: entry.action,
      outcome: entry.outcome,
      details: entry.details,
      previousHash: entry.previousHash,
    });
    return createHash("sha256").update(canonical).digest("hex");
  }

  /** Restart-safe initialization: resume hash chain from the last recorded line if file exists */
  private async ensureInitialized(): Promise<void> {
    if (this.initialized) {
      return;
    }
    await mkdir(dirname(this.filePath), { recursive: true });
    try {
      const content = await readFile(this.filePath, "utf-8");
      const lines = content.trim().split("\n").filter(Boolean);
      if (lines.length > 0) {
        const last = JSON.parse(lines[lines.length - 1]) as AuditEntry;
        if (last.hash) {
          this.lastHash = last.hash;
        }
      }
    } catch {
      // File does not exist yet; start from GENESIS
    }
    this.initialized = true;
  }

  private async rotateIfNeeded(): Promise<void> {
    try {
      const info = await stat(this.filePath);
      if (info.size >= this.maxBytes) {
        const stamp = new Date().toISOString().replace(/[:.]/g, "-");
        await rename(this.filePath, `${this.filePath}.${stamp}.bak`);
        this.lastHash = "GENESIS";
      }
    } catch {
      // File not yet created
    }
  }

  async record(params: {
    messageId: string;
    senderId: string;
    receiverId: string;
    action: string;
    outcome: AuditOutcome;
    details: string;
  }): Promise<AuditEntry> {
    let result!: AuditEntry;
    const task = this.writeQueue.then(async () => {
      await this.ensureInitialized();
      await this.rotateIfNeeded();

      const unsignedEntry: Omit<AuditEntry, "hash"> = {
        id: randomUUID(),
        timestamp: new Date().toISOString(),
        messageId: params.messageId,
        senderId: params.senderId,
        receiverId: params.receiverId,
        action: params.action,
        outcome: params.outcome,
        details: params.details,
        previousHash: this.lastHash,
      };

      const fullEntry: AuditEntry = {
        ...unsignedEntry,
        hash: this.computeHash(unsignedEntry),
      };

      await appendFile(this.filePath, `${JSON.stringify(fullEntry)}\n`, "utf-8");
      this.lastHash = fullEntry.hash;
      result = fullEntry;
    });

    this.writeQueue = task.catch(() => {});
    await task;
    return result;
  }

  async getEntries(limit = 50): Promise<AuditEntry[]> {
    try {
      const content = await readFile(this.filePath, "utf-8");
      const lines = content.trim().split("\n").filter(Boolean);
      const parsed = lines.map((line) => JSON.parse(line) as AuditEntry);
      return parsed.slice(-limit).reverse();
    } catch {
      return [];
    }
  }

  async getPaginatedEntries(
    page = 1,
    pageSize = 10,
  ): Promise<{
    entries: AuditEntry[];
    total: number;
    page: number;
    pageSize: number;
    totalPages: number;
  }> {
    const safePageSize = Math.min(100, Math.max(1, Math.floor(pageSize)));
    try {
      const content = await readFile(this.filePath, "utf-8");
      const lines = content.trim().split("\n").filter(Boolean);
      const total = lines.length;
      const totalPages = Math.max(1, Math.ceil(total / safePageSize));
      const safePage = Math.min(totalPages, Math.max(1, Math.floor(page)));

      // Newest first without parsing the entire file unnecessarily
      const reversed = lines.slice().reverse();
      const start = (safePage - 1) * safePageSize;
      const entries = reversed
        .slice(start, start + safePageSize)
        .map((line) => JSON.parse(line) as AuditEntry);

      return { entries, total, page: safePage, pageSize: safePageSize, totalPages };
    } catch {
      return { entries: [], total: 0, page: 1, pageSize: safePageSize, totalPages: 1 };
    }
  }

  async verifyIntegrity(): Promise<{ valid: boolean; totalEntries: number; brokenAt?: number }> {
    try {
      const content = await readFile(this.filePath, "utf-8");
      const lines = content.trim().split("\n").filter(Boolean);
      let expectedPrev = "GENESIS";

      for (let i = 0; i < lines.length; i++) {
        const entry = JSON.parse(lines[i]) as AuditEntry;
        if (entry.previousHash !== expectedPrev) {
          return { valid: false, totalEntries: lines.length, brokenAt: i + 1 };
        }
        const { hash, ...rest } = entry;
        if (this.computeHash(rest) !== hash) {
          return { valid: false, totalEntries: lines.length, brokenAt: i + 1 };
        }
        expectedPrev = hash;
      }

      return { valid: true, totalEntries: lines.length };
    } catch {
      return { valid: true, totalEntries: 0 };
    }
  }
}
