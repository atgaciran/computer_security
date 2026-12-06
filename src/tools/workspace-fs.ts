/**
 * Secure Workspace File Sandbox (OpenCode-Style Path & HITL Isolation)
 *
 * Security controls:
 *  1. Strict Root Jail: blocks path traversal (`../`) and symlink escapes outside workspace root
 *  2. Secret File Denylist: blocks reading/writing `.env`, `.git`, private keys (`.pem`, `.key`, `id_rsa`)
 *  3. Size Cap: prevents memory exhaustion on huge files (default 128 KB)
 *  4. Separation of Read vs Write: `coder` can only read & propose patches; writing to disk
 *     requires explicit Human-in-the-Loop (HITL) approval via `HitlGate`.
 */

import { mkdir, readFile, realpath, stat, writeFile } from "node:fs/promises";
import { basename, dirname, isAbsolute, relative, resolve, sep } from "node:path";
import type { HitlGate } from "../hitl-gate.ts";

const BLOCKED_FILENAMES = new Set([
  ".env",
  ".env.local",
  ".env.production",
  ".env.development",
  "id_rsa",
  "id_ed25519",
  ".npmrc",
]);

const BLOCKED_EXTENSIONS = new Set([".pem", ".key", ".pfx", ".p12", ".jks"]);

export interface PatchProposal {
  relativePath: string;
  originalPreview: string;
  newContent: string;
  byteSize: number;
}

export class WorkspaceFileSandbox {
  private readonly rootDir: string;
  private readonly maxBytes: number;

  constructor(rootDir: string, maxBytes = 128 * 1024) {
    this.rootDir = resolve(rootDir);
    this.maxBytes = maxBytes;
  }

  private isSensitivePath(targetPath: string): string | null {
    const normalized = targetPath.replace(/\\/g, "/");
    const segments = normalized.split("/");
    if (segments.includes(".git")) {
      return "Access to .git directory is blocked.";
    }
    const name = basename(targetPath).toLowerCase();
    if (BLOCKED_FILENAMES.has(name) || name.startsWith(".env.")) {
      return `Access to sensitive file "${name}" is blocked by security policy.`;
    }
    for (const ext of BLOCKED_EXTENSIONS) {
      if (name.endsWith(ext)) {
        return `Access to private key/certificate file (*${ext}) is blocked.`;
      }
    }
    return null;
  }

  private async resolveSafePath(relPath: string, mustExist: boolean): Promise<string> {
    if (!relPath || isAbsolute(relPath)) {
      throw new Error("Only workspace-relative paths are allowed.");
    }

    const candidate = resolve(this.rootDir, relPath);
    const rel = relative(this.rootDir, candidate);
    if (rel.startsWith("..") || isAbsolute(rel)) {
      throw new Error(`Path traversal blocked: "${relPath}" escapes workspace root.`);
    }

    const sensitiveReason = this.isSensitivePath(candidate);
    if (sensitiveReason) {
      throw new Error(sensitiveReason);
    }

    // Symlink escape defense
    const realRoot = await realpath(this.rootDir);
    if (mustExist) {
      const realTarget = await realpath(candidate);
      const realRel = relative(realRoot, realTarget);
      if (realRel.startsWith("..") || isAbsolute(realRel)) {
        throw new Error(`Symlink escape blocked: "${relPath}" resolves outside workspace.`);
      }
      return realTarget;
    }

    // For new files, verify parent directory (if existing) does not symlink outside root
    const parentDir = dirname(candidate);
    try {
      const realParent = await realpath(parentDir);
      const parentRel = relative(realRoot, realParent);
      if (parentRel.startsWith("..") || isAbsolute(parentRel)) {
        throw new Error(`Symlink escape blocked in parent directory of "${relPath}".`);
      }
    } catch {
      // Parent does not exist yet; candidate path was already verified within rootDir
      if (!candidate.startsWith(this.rootDir + sep)) {
        throw new Error(`Path "${relPath}" is outside workspace root.`);
      }
    }

    return candidate;
  }

  /** Safe read-only access for Researcher / Coder / Verifier agents */
  async readFileSafe(relPath: string): Promise<{ ok: true; content: string } | { ok: false; reason: string }> {
    try {
      const safePath = await this.resolveSafePath(relPath, true);
      const info = await stat(safePath);
      if (info.size > this.maxBytes) {
        return { ok: false, reason: `File size (${info.size} bytes) exceeds sandbox limit (${this.maxBytes} bytes).` };
      }
      const content = await readFile(safePath, "utf-8");
      return { ok: true, content };
    } catch (err) {
      return { ok: false, reason: err instanceof Error ? err.message : String(err) };
    }
  }

  /** Coder proposes a file change WITHOUT mutating disk */
  async proposePatch(
    relPath: string,
    newContent: string,
  ): Promise<{ ok: true; proposal: PatchProposal } | { ok: false; reason: string }> {
    try {
      const byteSize = Buffer.byteLength(newContent, "utf-8");
      if (byteSize > this.maxBytes) {
        return { ok: false, reason: `Patch size (${byteSize} bytes) exceeds limit (${this.maxBytes} bytes).` };
      }
      const safePath = await this.resolveSafePath(relPath, false);
      let originalPreview = "<new file>";
      try {
        const existing = await readFile(safePath, "utf-8");
        originalPreview = existing.slice(0, 300);
      } catch {
        // New file
      }
      return {
        ok: true,
        proposal: {
          relativePath: relPath,
          originalPreview,
          newContent,
          byteSize,
        },
      };
    } catch (err) {
      return { ok: false, reason: err instanceof Error ? err.message : String(err) };
    }
  }

  /**
   * Privileged write: pauses at HitlGate for human approval before writing a single byte.
   */
  async applyPatchWithHitl(params: {
    proposal: PatchProposal;
    hitlGate: HitlGate;
    requestedBy: string;
  }): Promise<{ applied: boolean; reason: string }> {
    try {
      const safePath = await this.resolveSafePath(params.proposal.relativePath, false);

      const decision = await params.hitlGate.requestApproval({
        senderId: params.requestedBy,
        receiverId: "workspace-fs-sandbox",
        action: "apply_file_patch",
        summary: `Write ${params.proposal.byteSize} bytes to "${params.proposal.relativePath}"`,
        reason: "Disk mutation requires explicit Human-in-the-Loop (HITL) approval.",
      });

      if (!decision.approved) {
        return {
          applied: false,
          reason: `File write denied by HITL (${decision.decidedBy}): ${decision.reason ?? "denied"}`,
        };
      }

      await mkdir(dirname(safePath), { recursive: true });
      await writeFile(safePath, params.proposal.newContent, "utf-8");
      return {
        applied: true,
        reason: `Patch applied to "${params.proposal.relativePath}" (approved by ${decision.decidedBy}).`,
      };
    } catch (err) {
      return { applied: false, reason: err instanceof Error ? err.message : String(err) };
    }
  }
}
