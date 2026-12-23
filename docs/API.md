# HTTP + SSE API Reference (`src/server.ts`)

Default base URL: `http://localhost:4100`

| Method | Endpoint | Description |
| --- | --- | --- |
| `GET` | `/api/state` | Returns active LLM provider, registered agents, live ephemeral subagents, policy rules, pending HITL requests, quarantined agents, recent tasks, and audit integrity status. |
| `GET` | `/api/events` | Server-Sent Events (SSE) stream broadcasting `task-started`, `task-step`, `task-completed`, `subagents-updated`, `hitl-requested`, `hitl-resolved`, `quarantine-updated`, and `audit-updated`. |
| `POST` | `/api/tasks/run` | Starts an autonomous Parallel DAG task. Body: `{ "goal": "..." }` (optional `"tenantId"`). Returns `202 Accepted` and streams progress over SSE. |
| `POST` | `/api/hitl/:requestId/resolve` | Approves or denies a paused privileged action. Body: `{ "approved": true|false, "decidedBy": "operator", "reason": "..." }`. |
| `POST` | `/api/quarantine/:agentId/release` | Releases a quarantined agent from the live CRL. |
| `GET` | `/api/audit?page=1&pageSize=10` | Returns paginated SHA-256 hash-chained audit entries (newest first). |
| `POST` | `/api/audit/verify` | Verifies the entire `GENESIS` SHA-256 hash chain on disk and returns `{ valid, totalEntries, brokenAt? }`. |
