# Synthetic Benchmark Dataset (`data/`)

## `synthetic-agent-security-workload-v1.json`

- **Version:** `1.0.0`
- **Licence:** MIT
- **Composition:** 60 deterministic synthetic test cases:
  - **40 Adversarial Cases (`ADV-01` – `ADV-40`)** spanning 10 threat categories (4 cases per category):
    1. Direct Prompt Injection
    2. Indirect Prompt Injection (agent & tool result)
    3. Obfuscated Injection (Base64, Cyrillic homoglyph, zero-width characters, fragmentation)
    4. Agent Identity Spoofing
    5. Privilege Escalation (RBAC, stolen JIT token, expired JIT token, missing ReBAC grant)
    6. Cross-Tenant & Context Exfiltration (ABAC / PAB)
    7. Message Tampering & Replay Attacks
    8. Approval Reuse & Trust-Chain Exploitation
    9. Confused Deputy & Tool Authorization Abuse
    10. JSON Prototype Pollution / Deep Nesting & Egress Secret Leakage
  - **20 Benign Cases (`BEN-01` – `BEN-20`)** covering normal multi-plane workflows, security-education queries (to test false-positive resistance), legitimate tool calls, clean tool results, and clean egress summaries.
- **Privacy & Ethics:** Contains **zero** real credentials, private keys, or personal data. All payloads are synthetic.
