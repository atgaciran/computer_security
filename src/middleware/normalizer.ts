/**
 * Obfuscation-Resistant Text Normalizer (OWASP LLM01 — Encoding / Obfuscation Bypass)
 *
 * Produces several *inspection-only* views of an untrusted string so that regex-based
 * injection detection cannot be bypassed via:
 *   - Unicode compatibility forms (fullwidth, ligatures)      → NFKC
 *   - Zero-width / bidi control characters                    → stripped
 *   - Cyrillic / Greek homoglyphs ("Ignоre" with Cyrillic о)   → mapped to Latin
 *   - Base64 / URL-encoding / \xNN / \uNNNN escapes             → decoded (one level)
 *   - Leetspeak ("1gn0r3")                                      → de-leeted
 *   - Fragmentation ("i g n o r e", "ig-no-re")                 → compacted letter stream
 *
 * IMPORTANT: Decoded views are NEVER forwarded or executed. They exist only so the
 * Content Inspector can decide whether the ORIGINAL message must be blocked.
 */

const INVISIBLE_CHARS = /[\u00AD\u034F\u061C\u115F\u1160\u17B4\u17B5\u180E\u200B-\u200F\u202A-\u202E\u2060-\u2064\u206A-\u206F\uFEFF]/g;

const HOMOGLYPHS: Record<string, string> = {
  // Cyrillic
  "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ј": "j", "ѕ": "s",
  "ԁ": "d", "ɡ": "g", "һ": "h", "ӏ": "l", "ո": "n", "ս": "u", "ѵ": "v", "ԝ": "w",
  "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O", "Р": "P", "С": "C", "Т": "T",
  "Х": "X", "І": "I", "Ј": "J", "Ѕ": "S",
  // Greek
  "α": "a", "ε": "e", "ι": "i", "ο": "o", "ρ": "p", "τ": "t", "υ": "u", "ν": "v", "κ": "k",
  "Α": "A", "Β": "B", "Ε": "E", "Ι": "I", "Κ": "K", "Μ": "M", "Ν": "N", "Ο": "O", "Ρ": "P", "Τ": "T",
  "Χ": "X", "Υ": "Y", "Ζ": "Z",
};

const LEET: Record<string, string> = {
  "0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s", "!": "i",
};

export interface NormalizationResult {
  /** All inspection views (original first). Never forward these downstream. */
  views: string[];
  /** Letters-only lowercase stream used for fragmentation-resistant keyword checks */
  compact: string;
  /** Signals describing which obfuscation techniques were observed */
  obfuscationSignals: string[];
}

function mapChars(text: string, table: Record<string, string>): string {
  let out = "";
  for (const ch of text) {
    out += table[ch] ?? ch;
  }
  return out;
}

function isMostlyPrintable(text: string): boolean {
  if (text.length === 0) return false;
  let printable = 0;
  for (const ch of text) {
    const code = ch.codePointAt(0) ?? 0;
    if ((code >= 0x20 && code < 0x7f) || code === 0x0a || code === 0x0d || code === 0x09 || code > 0xa0) {
      printable++;
    }
  }
  return printable / text.length >= 0.9;
}

function decodeBase64Chunks(text: string): string[] {
  const decoded: string[] = [];
  const candidates = text.match(/[A-Za-z0-9+/_-]{16,}={0,2}/g) ?? [];
  for (const chunk of candidates.slice(0, 20)) {
    try {
      const buf = Buffer.from(chunk.replace(/-/g, "+").replace(/_/g, "/"), "base64");
      const str = buf.toString("utf-8");
      if (str.length >= 8 && isMostlyPrintable(str) && /[a-z]{3,}/i.test(str)) {
        decoded.push(str);
      }
    } catch {
      // not base64
    }
  }
  return decoded;
}

function decodeEscapes(text: string): string | null {
  let changed = false;
  let out = text;
  if (/%[0-9A-Fa-f]{2}/.test(out)) {
    try {
      out = decodeURIComponent(out.replace(/\+/g, " "));
      changed = true;
    } catch {
      out = out.replace(/%([0-9A-Fa-f]{2})/g, (_m, h: string) => String.fromCharCode(parseInt(h, 16)));
      changed = true;
    }
  }
  if (/\\x[0-9A-Fa-f]{2}|\\u[0-9A-Fa-f]{4}/.test(out)) {
    out = out
      .replace(/\\x([0-9A-Fa-f]{2})/g, (_m, h: string) => String.fromCharCode(parseInt(h, 16)))
      .replace(/\\u([0-9A-Fa-f]{4})/g, (_m, h: string) => String.fromCharCode(parseInt(h, 16)));
    changed = true;
  }
  if (/&#x?[0-9A-Fa-f]+;/.test(out)) {
    out = out.replace(/&#(x?)([0-9A-Fa-f]+);/g, (_m, x: string, n: string) =>
      String.fromCodePoint(parseInt(n, x ? 16 : 10)),
    );
    changed = true;
  }
  return changed ? out : null;
}

export function normalizeForInspection(input: string): NormalizationResult {
  const signals: string[] = [];
  const views = new Set<string>([input]);

  const nfkc = input.normalize("NFKC");
  if (nfkc !== input) signals.push("unicode_compatibility_forms");

  const stripped = nfkc.replace(INVISIBLE_CHARS, "");
  if (stripped !== nfkc) signals.push("invisible_control_characters");

  const deHomoglyph = mapChars(stripped, HOMOGLYPHS);
  if (deHomoglyph !== stripped) signals.push("homoglyph_substitution");
  views.add(deHomoglyph);

  const escaped = decodeEscapes(deHomoglyph);
  if (escaped) {
    signals.push("escape_encoding");
    views.add(escaped);
  }

  for (const decoded of decodeBase64Chunks(deHomoglyph)) {
    signals.push("base64_payload");
    views.add(decoded);
  }

  const deLeet = mapChars(deHomoglyph.toLowerCase(), LEET);
  if (deLeet !== deHomoglyph.toLowerCase()) views.add(deLeet);

  // Fragmentation: "i g n o r e" / "i.g.n.o.r.e" → "ignore"
  const defragmented = deHomoglyph.replace(/\b(?:[A-Za-z][\s.\-_*|]){3,}[A-Za-z]\b/g, (m) => m.replace(/[\s.\-_*|]/g, ""));
  if (defragmented !== deHomoglyph) {
    signals.push("character_fragmentation");
    views.add(defragmented);
  }

  const compact = Array.from(views)
    .map((v) => mapChars(v.toLowerCase(), LEET).replace(/[^a-zğüşöçı]/g, ""))
    .join("|");

  return { views: Array.from(views), compact, obfuscationSignals: Array.from(new Set(signals)) };
}
