/**
 * OWASP JSON & Message Payload Security Guard
 *
 * Defends against:
 *  - Prototype Pollution (__proto__, constructor, prototype keys)
 *  - Deep Nesting DoS / Stack Overflow (CWE-400 / OWASP API4:2023)
 *  - Oversized Payload / Memory Exhaustion (max byte size & max array/string lengths)
 *  - Unexpected Extra Fields (strict schema allowlist)
 */

const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype"]);

export interface JsonGuardLimits {
  maxBytes?: number;
  maxDepth?: number;
  maxArrayLength?: number;
  maxStringLength?: number;
  maxKeysPerObject?: number;
}

const DEFAULT_LIMITS: Required<JsonGuardLimits> = {
  maxBytes: 64 * 1024, // 64 KB
  maxDepth: 10,
  maxArrayLength: 200,
  maxStringLength: 32_768,
  maxKeysPerObject: 50,
};

export interface JsonValidationResult {
  valid: boolean;
  reason?: string;
}

/**
 * Recursively inspects a parsed value for prototype pollution keys,
 * excessive nesting depth, oversized strings/arrays, and key flooding.
 */
export function inspectJsonStructure(
  value: unknown,
  limits: JsonGuardLimits = {},
  depth = 0,
): JsonValidationResult {
  const cfg = { ...DEFAULT_LIMITS, ...limits };

  if (depth > cfg.maxDepth) {
    return { valid: false, reason: `JSON nesting depth exceeded maximum (${cfg.maxDepth}).` };
  }

  if (value === null || value === undefined) {
    return { valid: true };
  }

  if (typeof value === "string") {
    if (value.length > cfg.maxStringLength) {
      return { valid: false, reason: `String length exceeded maximum (${cfg.maxStringLength} chars).` };
    }
    return { valid: true };
  }

  if (typeof value === "number" || typeof value === "boolean") {
    return { valid: true };
  }

  if (Array.isArray(value)) {
    if (value.length > cfg.maxArrayLength) {
      return { valid: false, reason: `Array length exceeded maximum (${cfg.maxArrayLength} items).` };
    }
    for (const item of value) {
      const res = inspectJsonStructure(item, cfg, depth + 1);
      if (!res.valid) return res;
    }
    return { valid: true };
  }

  if (typeof value === "object") {
    const keys = Object.keys(value as Record<string, unknown>);
    if (keys.length > cfg.maxKeysPerObject) {
      return { valid: false, reason: `Object key count exceeded maximum (${cfg.maxKeysPerObject}).` };
    }
    for (const key of keys) {
      if (FORBIDDEN_KEYS.has(key)) {
        return { valid: false, reason: `Prototype pollution key rejected: "${key}".` };
      }
      const res = inspectJsonStructure((value as Record<string, unknown>)[key], cfg, depth + 1);
      if (!res.valid) return res;
    }
    return { valid: true };
  }

  return { valid: false, reason: `Unsupported JSON value type: ${typeof value}` };
}

/**
 * Safely parses raw JSON text with byte-size limit and prototype-pollution blocking.
 */
export function safeParseJson<T = unknown>(
  raw: string,
  limits: JsonGuardLimits = {},
): { ok: true; data: T } | { ok: false; reason: string } {
  const maxBytes = limits.maxBytes ?? DEFAULT_LIMITS.maxBytes;
  const byteLength = Buffer.byteLength(raw, "utf-8");
  if (byteLength > maxBytes) {
    return { ok: false, reason: `Payload size (${byteLength} bytes) exceeds limit (${maxBytes} bytes).` };
  }

  // Raw-text pre-check for __proto__ / constructor / prototype keys before JSON.parse
  if (/"(__proto__|constructor|prototype)"\s*:/.test(raw)) {
    return { ok: false, reason: "Prototype pollution pattern detected in raw JSON payload." };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    return { ok: false, reason: `Malformed JSON: ${err instanceof Error ? err.message : String(err)}` };
  }

  const structCheck = inspectJsonStructure(parsed, limits);
  if (!structCheck.valid) {
    return { ok: false, reason: structCheck.reason ?? "JSON structure validation failed." };
  }

  return { ok: true, data: parsed as T };
}

const ALLOWED_ENVELOPE_KEYS = new Set([
  "version",
  "messageId",
  "senderId",
  "receiverId",
  "timestamp",
  "nonce",
  "action",
  "sensitivity",
  "iv",
  "authTag",
  "ciphertext",
  "signature",
]);

/**
 * Strict schema validation for incoming SecureEnvelope objects (additionalProperties: false).
 */
export function validateEnvelopeSchema(envelope: unknown): JsonValidationResult {
  if (!envelope || typeof envelope !== "object" || Array.isArray(envelope)) {
    return { valid: false, reason: "Envelope must be a JSON object." };
  }

  const struct = inspectJsonStructure(envelope, { maxDepth: 4, maxKeysPerObject: 20 });
  if (!struct.valid) return struct;

  const obj = envelope as Record<string, unknown>;
  for (const key of Object.keys(obj)) {
    if (!ALLOWED_ENVELOPE_KEYS.has(key)) {
      return { valid: false, reason: `Unexpected extra envelope field rejected: "${key}".` };
    }
  }

  const requiredStrings = [
    "version",
    "messageId",
    "senderId",
    "receiverId",
    "timestamp",
    "nonce",
    "action",
    "sensitivity",
    "iv",
    "authTag",
    "ciphertext",
    "signature",
  ];
  for (const field of requiredStrings) {
    if (typeof obj[field] !== "string" || (obj[field] as string).length === 0) {
      return { valid: false, reason: `Missing or invalid envelope field: "${field}".` };
    }
  }

  return { valid: true };
}
