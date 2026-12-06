/**
 * Layer 1: Cryptographic Identity, Confidentiality, Integrity & Replay Protection
 *
 * - Asymmetric Identity & Non-Repudiation: Ed25519 digital signatures
 * - Confidentiality & AEAD Integrity: AES-256-GCM with AAD (sender, receiver, action, nonce)
 * - Replay Protection: Timestamp freshness window + Nonce deduplication cache
 * - Timing-safe comparisons via crypto.timingSafeEqual
 */

import {
  createCipheriv,
  createDecipheriv,
  createPrivateKey,
  createPublicKey,
  diffieHellman,
  generateKeyPairSync,
  hkdfSync,
  randomBytes,
  randomUUID,
  sign,
  timingSafeEqual,
  verify,
} from "node:crypto";
import type { AgentMessagePayload, SecureEnvelope } from "./types.ts";

export interface AgentKeyPair {
  publicKeyPem: string;
  privateKeyPem: string;
}

/** Generate an Ed25519 key pair for an AI agent (digital signatures & identity) */
export function generateAgentKeyPair(): AgentKeyPair {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519", {
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });
  return { publicKeyPem: publicKey, privateKeyPem: privateKey };
}

/** Generate an X25519 key pair for O(N) scalable ECDH pairwise key agreement */
export function generateEncryptionKeyPair(): AgentKeyPair {
  const { publicKey, privateKey } = generateKeyPairSync("x25519", {
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });
  return { publicKeyPem: publicKey, privateKeyPem: privateKey };
}

/**
 * Derives a unique 256-bit AES-GCM channel key for any pair of agents (A <-> B)
 * using X25519 ECDH + HKDF-SHA256. Eliminates O(N^2) static key distribution for 50-100+ agents.
 */
export function derivePairwiseChannelKey(params: {
  ownPrivateKeyPem: string;
  peerPublicKeyPem: string;
  agentA: string;
  agentB: string;
}): string {
  const sharedSecret = diffieHellman({
    privateKey: createPrivateKey(params.ownPrivateKeyPem),
    publicKey: createPublicKey(params.peerPublicKeyPem),
  });
  const orderedPair = [params.agentA, params.agentB].sort().join("<->");
  const derived = hkdfSync(
    "sha256",
    sharedSecret,
    Buffer.from("inter-agent-zero-trust-v1", "utf-8"),
    Buffer.from(orderedPair, "utf-8"),
    32,
  );
  return Buffer.from(derived).toString("base64");
}

/** Generate a 256-bit symmetric key (base64) for AES-256-GCM channel encryption */
export function generateChannelKey(): string {
  return randomBytes(32).toString("base64");
}

/** Timing-safe string comparison (fixes timing-attack gap in naive === checks) */
export function safeStringEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a, "utf-8");
  const bufB = Buffer.from(b, "utf-8");
  if (bufA.length !== bufB.length) {
    return false;
  }
  return timingSafeEqual(bufA, bufB);
}

function buildCanonicalSigningInput(envelope: Omit<SecureEnvelope, "signature">): Buffer {
  const canonical = JSON.stringify({
    version: envelope.version,
    messageId: envelope.messageId,
    senderId: envelope.senderId,
    receiverId: envelope.receiverId,
    timestamp: envelope.timestamp,
    nonce: envelope.nonce,
    action: envelope.action,
    sensitivity: envelope.sensitivity,
    iv: envelope.iv,
    authTag: envelope.authTag,
    ciphertext: envelope.ciphertext,
  });
  return Buffer.from(canonical, "utf-8");
}

function buildAad(params: {
  messageId: string;
  senderId: string;
  receiverId: string;
  action: string;
  nonce: string;
}): Buffer {
  return Buffer.from(
    `${params.messageId}|${params.senderId}|${params.receiverId}|${params.action}|${params.nonce}`,
    "utf-8",
  );
}

/**
 * Encrypts and signs an inter-agent message into a SecureEnvelope.
 */
export function sealEnvelope(params: {
  senderId: string;
  receiverId: string;
  payload: AgentMessagePayload;
  senderPrivateKeyPem: string;
  channelKeyBase64: string;
  timestamp?: string;
  nonce?: string;
}): SecureEnvelope {
  const messageId = randomUUID();
  const timestamp = params.timestamp ?? new Date().toISOString();
  const nonce = params.nonce ?? randomBytes(16).toString("hex");
  const iv = randomBytes(12);
  const key = Buffer.from(params.channelKeyBase64, "base64");

  if (key.length !== 32) {
    throw new Error("AES-256-GCM requires a 32-byte channel key.");
  }

  const cipher = createCipheriv("aes-256-gcm", key, iv);
  cipher.setAAD(
    buildAad({
      messageId,
      senderId: params.senderId,
      receiverId: params.receiverId,
      action: params.payload.action,
      nonce,
    }),
  );

  const plaintext = Buffer.from(JSON.stringify(params.payload), "utf-8");
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const authTag = cipher.getAuthTag();

  const unsignedEnvelope: Omit<SecureEnvelope, "signature"> = {
    version: "1.0",
    messageId,
    senderId: params.senderId,
    receiverId: params.receiverId,
    timestamp,
    nonce,
    action: params.payload.action,
    sensitivity: params.payload.sensitivity,
    iv: iv.toString("base64"),
    authTag: authTag.toString("base64"),
    ciphertext: ciphertext.toString("base64"),
  };

  const signature = sign(
    null,
    buildCanonicalSigningInput(unsignedEnvelope),
    params.senderPrivateKeyPem,
  ).toString("base64");

  return {
    ...unsignedEnvelope,
    signature,
  };
}

/**
 * Verifies Ed25519 signature and decrypts AES-256-GCM ciphertext.
 */
export function openEnvelope(params: {
  envelope: SecureEnvelope;
  senderPublicKeyPem: string;
  channelKeyBase64: string;
}): { ok: true; payload: AgentMessagePayload } | { ok: false; reason: string } {
  const { envelope, senderPublicKeyPem, channelKeyBase64 } = params;

  const { signature, ...unsignedPart } = envelope;
  const sigBuf = Buffer.from(signature, "base64");
  const isSignatureValid = verify(
    null,
    buildCanonicalSigningInput(unsignedPart),
    senderPublicKeyPem,
    sigBuf,
  );

  if (!isSignatureValid) {
    return { ok: false, reason: "Ed25519 digital signature verification failed (tampered or spoofed sender)." };
  }

  try {
    const key = Buffer.from(channelKeyBase64, "base64");
    const iv = Buffer.from(envelope.iv, "base64");
    const authTag = Buffer.from(envelope.authTag, "base64");
    const ciphertext = Buffer.from(envelope.ciphertext, "base64");

    const decipher = createDecipheriv("aes-256-gcm", key, iv, { authTagLength: 16 });
    decipher.setAAD(
      buildAad({
        messageId: envelope.messageId,
        senderId: envelope.senderId,
        receiverId: envelope.receiverId,
        action: envelope.action,
        nonce: envelope.nonce,
      }),
    );
    decipher.setAuthTag(authTag);

    const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString("utf-8");
    const payload = JSON.parse(plaintext) as AgentMessagePayload;

    if (payload.action !== envelope.action || payload.sensitivity !== envelope.sensitivity) {
      return { ok: false, reason: "Envelope header mismatch with decrypted payload metadata." };
    }

    return { ok: true, payload };
  } catch (err) {
    return {
      ok: false,
      reason: `AES-256-GCM decryption/authentication failed: ${err instanceof Error ? err.message : String(err)}`,
    };
  }
}

/**
 * Replay Attack Guard: validates timestamp freshness and rejects previously seen nonces.
 */
export class ReplayGuard {
  private readonly maxSkewMs: number;
  private readonly seenNonces: Map<string, number> = new Map();

  constructor(maxSkewMs = 60_000) {
    this.maxSkewMs = maxSkewMs;
  }

  checkAndRecord(senderId: string, nonce: string, timestampIso: string, nowMs = Date.now()): {
    valid: boolean;
    reason?: string;
  } {
    const msgTime = Date.parse(timestampIso);
    if (Number.isNaN(msgTime)) {
      return { valid: false, reason: "Invalid ISO-8601 timestamp." };
    }

    if (Math.abs(nowMs - msgTime) > this.maxSkewMs) {
      return {
        valid: false,
        reason: `Message timestamp outside allowed freshness window (${this.maxSkewMs}ms).`,
      };
    }

    // Evict expired nonces
    for (const [key, recordedAt] of this.seenNonces.entries()) {
      if (nowMs - recordedAt > this.maxSkewMs * 2) {
        this.seenNonces.delete(key);
      }
    }

    const compositeKey = `${senderId}:${nonce}`;
    if (this.seenNonces.has(compositeKey)) {
      return { valid: false, reason: "Replay attack detected: duplicate nonce." };
    }

    this.seenNonces.set(compositeKey, nowMs);
    return { valid: true };
  }
}

// ─── Field-Level End-to-End Encryption (RFC 7516 JWE-Style Compact Token) ────

/**
 * Encrypts a confidential field directly for the target receiver agent using
 * an ephemeral X25519 keypair + HKDF-SHA256 + AES-256-GCM with AAD.
 *
 * Even the Security Broker (which decrypts the outer envelope for DLP/Injection inspection)
 * CANNOT read this field — only the intended receiver agent holding its X25519 private key can.
 *
 * Compact format (5 base64url segments): header.ephemeralPubSpkiDer.iv.ciphertext.authTag
 */
export function sealConfidentialField(params: {
  plaintext: string;
  receiverEncryptionPublicKeyPem: string;
  senderId: string;
  receiverId: string;
  taskId?: string;
}): string {
  const ephemeral = generateEncryptionKeyPair();
  const sharedSecret = diffieHellman({
    privateKey: createPrivateKey(ephemeral.privateKeyPem),
    publicKey: createPublicKey(params.receiverEncryptionPublicKeyPem),
  });
  const cek = Buffer.from(
    hkdfSync(
      "sha256",
      sharedSecret,
      Buffer.from("e2ee-field-jwe-v1", "utf-8"),
      Buffer.from(`${params.senderId}->${params.receiverId}`, "utf-8"),
      32,
    ),
  );

  const header = Buffer.from(
    JSON.stringify({ alg: "ECDH-ES", enc: "A256GCM", typ: "JWE-FIELD" }),
    "utf-8",
  ).toString("base64url");
  const ephPubDer = createPublicKey(ephemeral.publicKeyPem)
    .export({ type: "spki", format: "der" })
    .toString("base64url");
  const iv = randomBytes(12);
  const aad = Buffer.from(
    `${header}|${params.senderId}|${params.receiverId}|${params.taskId ?? ""}`,
    "utf-8",
  );

  const cipher = createCipheriv("aes-256-gcm", cek, iv);
  cipher.setAAD(aad);
  const ct = Buffer.concat([cipher.update(Buffer.from(params.plaintext, "utf-8")), cipher.final()]);
  const tag = cipher.getAuthTag();

  return [
    header,
    ephPubDer,
    iv.toString("base64url"),
    ct.toString("base64url"),
    tag.toString("base64url"),
  ].join(".");
}

/**
 * Decrypts a Field-Level E2EE compact token using the receiver agent's X25519 private key.
 */
export function openConfidentialField(params: {
  token: string;
  receiverEncryptionPrivateKeyPem: string;
  senderId: string;
  receiverId: string;
  taskId?: string;
}): { ok: true; plaintext: string } | { ok: false; reason: string } {
  const parts = params.token.split(".");
  if (parts.length !== 5) {
    return { ok: false, reason: "Malformed E2EE field token (expected 5 JWE segments)." };
  }
  const [header, ephPubB64, ivB64, ctB64, tagB64] = parts;
  try {
    const ephPubKey = createPublicKey({
      key: Buffer.from(ephPubB64, "base64url"),
      format: "der",
      type: "spki",
    });
    const sharedSecret = diffieHellman({
      privateKey: createPrivateKey(params.receiverEncryptionPrivateKeyPem),
      publicKey: ephPubKey,
    });
    const cek = Buffer.from(
      hkdfSync(
        "sha256",
        sharedSecret,
        Buffer.from("e2ee-field-jwe-v1", "utf-8"),
        Buffer.from(`${params.senderId}->${params.receiverId}`, "utf-8"),
        32,
      ),
    );
    const aad = Buffer.from(
      `${header}|${params.senderId}|${params.receiverId}|${params.taskId ?? ""}`,
      "utf-8",
    );
    const decipher = createDecipheriv("aes-256-gcm", cek, Buffer.from(ivB64, "base64url"), {
      authTagLength: 16,
    });
    decipher.setAAD(aad);
    decipher.setAuthTag(Buffer.from(tagB64, "base64url"));
    const plaintext = Buffer.concat([
      decipher.update(Buffer.from(ctB64, "base64url")),
      decipher.final(),
    ]).toString("utf-8");
    return { ok: true, plaintext };
  } catch (err) {
    return {
      ok: false,
      reason: `Field-level E2EE decryption failed: ${err instanceof Error ? err.message : String(err)}`,
    };
  }
}
