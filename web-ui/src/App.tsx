import { useEffect, useRef, useState, type ReactNode } from "react";

interface HitlRequest {
  requestId: string;
  senderId: string;
  receiverId: string;
  action: string;
  summary: string;
  reason: string;
  createdAt: string;
}

interface AuditEntry {
  id: string;
  timestamp: string;
  messageId: string;
  senderId: string;
  receiverId: string;
  action: string;
  outcome: string;
  details: string;
  previousHash: string;
  hash: string;
}

interface AuditIntegrity {
  valid: boolean;
  totalEntries: number;
  brokenAt?: number;
}

interface QuarantineRecord {
  agentId: string;
  quarantinedAt: string;
  reason: string;
  strikes: number;
}

interface StageStepRecord {
  stage: number;
  from: string;
  to: string;
  action: string;
  delivered: boolean;
  outcome: string;
  reason: string;
  hasConfidentialE2ee?: boolean;
}

interface EphemeralSubagentInfo {
  agentId: string;
  role: string;
  taskId: string;
  tenantId: string;
  spawnedAt: string;
}

interface TaskExecutionReport {
  taskId: string;
  goal: string;
  tenantId: string;
  llmProvider: string;
  steps: StageStepRecord[];
  finalResponse?: string;
  verifiedSources?: Array<{ url: string; domainTier: string }>;
  ephemeralAgentsSpawned?: number;
  ephemeralAgentsDestroyed?: number;
  durationMs: number;
  completed: boolean;
}

interface ChatMessage {
  id: string;
  sender: "user" | "system";
  text: string;
  time: string;
  steps?: StageStepRecord[];
  sources?: Array<{ url: string; domainTier: string }>;
  meta?: string;
}

function nowTime(): string {
  return new Date().toLocaleTimeString("tr-TR", { hour: "2-digit", minute: "2-digit" });
}

/** XSS-safe lightweight Markdown renderer (no dangerouslySetInnerHTML) */
function renderInline(text: string): ReactNode[] {
  const parts = text.split(/(\*\*[^*]+\*\*|`[^`]+`)/g);
  return parts.map((part, idx) => {
    if (part.startsWith("**") && part.endsWith("**")) {
      return <strong key={idx}>{part.slice(2, -2)}</strong>;
    }
    if (part.startsWith("`") && part.endsWith("`")) {
      return (
        <code key={idx} className="inline-code">
          {part.slice(1, -1)}
        </code>
      );
    }
    return part;
  });
}

function renderFormattedText(raw: string): ReactNode {
  const blocks = raw.split(/(```[\s\S]*?```)/g);
  return blocks.map((block, bIdx) => {
    if (block.startsWith("```") && block.endsWith("```")) {
      const code = block.replace(/^```[^\n]*\n?/, "").replace(/\n?```$/, "");
      return (
        <pre key={bIdx} className="code-block">
          <code>{code}</code>
        </pre>
      );
    }
    const lines = block.split("\n");
    return (
      <div key={bIdx} className="md-block">
        {lines.map((line, lIdx) => {
          const trimmed = line.trim();
          if (!trimmed) return <div key={lIdx} className="md-spacer" />;
          if (trimmed.startsWith("### ")) {
            return (
              <h4 key={lIdx} className="md-h4">
                {renderInline(trimmed.slice(4))}
              </h4>
            );
          }
          if (trimmed.startsWith("## ")) {
            return (
              <h3 key={lIdx} className="md-h3">
                {renderInline(trimmed.slice(3))}
              </h3>
            );
          }
          if (/^[-*•]\s+/.test(trimmed)) {
            return (
              <div key={lIdx} className="md-li">
                <span>•</span>
                <span>{renderInline(trimmed.replace(/^[-*•]\s+/, ""))}</span>
              </div>
            );
          }
          return (
            <p key={lIdx} className="md-p">
              {renderInline(trimmed)}
            </p>
          );
        })}
      </div>
    );
  });
}

export default function App() {
  const [connected, setConnected] = useState(false);
  const [llmProvider, setLlmProvider] = useState("...");
  const [pendingHitl, setPendingHitl] = useState<HitlRequest[]>([]);
  const [quarantined, setQuarantined] = useState<QuarantineRecord[]>([]);
  const [auditEntries, setAuditEntries] = useState<AuditEntry[]>([]);
  const [auditPage, setAuditPage] = useState(1);
  const [auditPageSize, setAuditPageSize] = useState(10);
  const [auditTotal, setAuditTotal] = useState(0);
  const [auditTotalPages, setAuditTotalPages] = useState(1);
  const [integrity, setIntegrity] = useState<AuditIntegrity>({ valid: true, totalEntries: 0 });

  const [messages, setMessages] = useState<ChatMessage[]>([
    {
      id: "welcome",
      sender: "system",
      text: "Merhaba. Aşağıya bir görev yazdığında yalnızca gereken geçici subagentlar otomatik doğar; kritik bir işlem gerekirse doğrudan burada onayına sunulur.",
      time: nowTime(),
    },
  ]);
  const [goalInput, setGoalInput] = useState("");
  const [taskRunning, setTaskRunning] = useState(false);
  const [activeSubagents, setActiveSubagents] = useState<EphemeralSubagentInfo[]>([]);
  const [lastTaskSubagentCount, setLastTaskSubagentCount] = useState<number | null>(null);

  const [decisionNotes, setDecisionNotes] = useState<Record<string, string>>({});
  const [statusBanner, setStatusBanner] = useState<string | null>(null);
  const [auditNotice, setAuditNotice] = useState<{ valid: boolean; text: string } | null>(null);

  const chatListRef = useRef<HTMLDivElement | null>(null);
  const auditPageRef = useRef(1);
  const auditPageSizeRef = useRef(10);

  useEffect(() => {
    auditPageRef.current = auditPage;
    auditPageSizeRef.current = auditPageSize;
  }, [auditPage, auditPageSize]);

  async function fetchAuditPage(page = auditPageRef.current, pageSize = auditPageSizeRef.current) {
    try {
      const res = await fetch(`/api/audit?page=${page}&pageSize=${pageSize}`);
      if (!res.ok) return;
      const data = (await res.json()) as {
        entries: AuditEntry[];
        total: number;
        page: number;
        pageSize: number;
        totalPages: number;
      };
      setAuditEntries(data.entries);
      setAuditTotal(data.total);
      setAuditPage(data.page);
      setAuditTotalPages(data.totalPages);
    } catch {
      // ignore
    }
  }

  useEffect(() => {
    const el = chatListRef.current;
    if (el) {
      el.scrollTop = el.scrollHeight;
    }
  }, [messages, pendingHitl]);

  function pushChat(msg: Omit<ChatMessage, "id" | "time">) {
    setMessages((prev) => [
      ...prev,
      { ...msg, id: `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`, time: nowTime() },
    ]);
  }

  async function refreshState() {
    try {
      const res = await fetch("/api/state");
      if (!res.ok) return;
      const data = await res.json();
      setLlmProvider(data.llmProvider ?? "mock");
      setActiveSubagents(data.activeSubagents ?? []);
      setPendingHitl(data.pendingHitl ?? []);
      setQuarantined(data.quarantinedAgents ?? []);
      setIntegrity(data.auditIntegrity ?? { valid: true, totalEntries: 0 });
      await fetchAuditPage(auditPageRef.current, auditPageSizeRef.current);
    } catch {
      setStatusBanner("Sunucuya bağlanılamadı (port 4100).");
    }
  }

  useEffect(() => {
    void refreshState();

    const es = new EventSource("/api/events");
    es.addEventListener("connected", (ev) => {
      setConnected(true);
      try {
        const d = JSON.parse(ev.data) as { llmProvider?: string };
        if (d.llmProvider) setLlmProvider(d.llmProvider);
      } catch {
        // ignore
      }
    });
    es.onerror = () => setConnected(false);

    es.addEventListener("task-started", () => {
      setTaskRunning(true);
    });

    es.addEventListener("subagents-updated", (ev) => {
      setActiveSubagents(JSON.parse(ev.data) as EphemeralSubagentInfo[]);
    });

    es.addEventListener("hitl-requested", (ev) => {
      const req = JSON.parse(ev.data) as HitlRequest;
      setPendingHitl((prev) => [req, ...prev.filter((r) => r.requestId !== req.requestId)]);
    });

    es.addEventListener("hitl-resolved", (ev) => {
      const decision = JSON.parse(ev.data) as {
        requestId: string;
        approved: boolean;
        decidedBy: string;
      };
      setPendingHitl((prev) => prev.filter((r) => r.requestId !== decision.requestId));
      pushChat({
        sender: "system",
        text: decision.approved
          ? `İşlem onaylandı (${decision.decidedBy}).`
          : `İşlem reddedildi (${decision.decidedBy}).`,
      });
    });

    es.addEventListener("quarantine-updated", (ev) => {
      setQuarantined(JSON.parse(ev.data) as QuarantineRecord[]);
    });

    es.addEventListener("task-completed", (ev) => {
      const report = JSON.parse(ev.data) as TaskExecutionReport;
      setTaskRunning(false);
      setActiveSubagents([]);
      if (typeof report.ephemeralAgentsSpawned === "number") {
        setLastTaskSubagentCount(report.ephemeralAgentsSpawned);
      }
      pushChat({
        sender: "system",
        text:
          report.finalResponse ||
          (report.completed
            ? `Görev tamamlandı (${report.durationMs} ms).`
            : "Görev güvenlik politikası veya operatör kararıyla durduruldu."),
        meta: `${report.completed ? "Tamamlandı" : "Durduruldu"} · ${report.durationMs} ms · ${report.tenantId}`,
        sources: report.verifiedSources,
        steps: report.steps,
      });
    });

    es.addEventListener("task-error", (ev) => {
      const d = JSON.parse(ev.data) as { error: string };
      setTaskRunning(false);
      setActiveSubagents([]);
      pushChat({ sender: "system", text: `Hata: ${d.error}` });
    });

    es.addEventListener("audit-updated", (ev) => {
      const payload = JSON.parse(ev.data) as
        | AuditEntry[]
        | { entries: AuditEntry[]; integrity: AuditIntegrity };
      if (!Array.isArray(payload)) {
        setIntegrity(payload.integrity);
      }
      void fetchAuditPage(auditPageRef.current, auditPageSizeRef.current);
    });

    return () => es.close();
  }, []);

  async function runAutonomousTask() {
    const goal = goalInput.trim();
    if (!goal || taskRunning) return;
    setGoalInput("");
    setTaskRunning(true);
    pushChat({ sender: "user", text: goal });

    try {
      const res = await fetch("/api/tasks/run", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ goal }),
      });
      if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        setTaskRunning(false);
        pushChat({ sender: "system", text: `Hata: ${err.error ?? "Görev başlatılamadı"}` });
      }
    } catch {
      setTaskRunning(false);
      pushChat({ sender: "system", text: "Sunucuya bağlanılamadı." });
    }
  }

  async function handleResolve(requestId: string, approved: boolean) {
    const reason =
      decisionNotes[requestId] ||
      (approved ? "Operatör tarafından onaylandı" : "Operatör tarafından reddedildi");
    const res = await fetch(`/api/hitl/${encodeURIComponent(requestId)}/resolve`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        approved,
        decidedBy: "admin",
        reason,
      }),
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      setStatusBanner(`Hata: ${err.error ?? "Karar iletilemedi"}`);
    }
  }

  async function releaseAgent(agentId: string) {
    const res = await fetch(`/api/quarantine/${encodeURIComponent(agentId)}/release`, {
      method: "POST",
    });
    if (res.ok) {
      setStatusBanner(`"${agentId}" karantinadan çıkarıldı.`);
      await refreshState();
    }
  }

  async function verifyAudit() {
    const res = await fetch("/api/audit/verify", { method: "POST" });
    const data = (await res.json()) as AuditIntegrity;
    setIntegrity(data);
    setAuditNotice({
      valid: data.valid,
      text: data.valid
        ? `Denetim zinciri geçerli (${data.totalEntries} kayıt).`
        : `Bütünlük ihlali tespit edildi (satır #${data.brokenAt}).`,
    });
  }

  function outcomeBadgeClass(outcome: string): string {
    if (outcome === "delivered" || outcome === "hitl_approved" || outcome === "pipeline_allowed") {
      return "badge badge-ok";
    }
    if (outcome === "delivered_redacted" || outcome === "pipeline_redacted") {
      return "badge badge-warn";
    }
    return "badge badge-danger";
  }

  const quarantinedIds = new Set(quarantined.map((q) => q.agentId));
  const hitlWaitingIds = new Set(pendingHitl.flatMap((h) => [h.senderId, h.receiverId]));

  function getSubagentStatus(agentId: string): { label: string; cls: string } {
    if (quarantinedIds.has(agentId)) return { label: "Karantinada", cls: "status-danger" };
    if (hitlWaitingIds.has(agentId)) return { label: "Onay Bekliyor", cls: "status-warn" };
    return { label: "Çalışıyor", cls: "status-active" };
  }

  return (
    <div className="container">
      <header className="header">
        <div>
          <h1>Güvenlik &amp; Onay Paneli</h1>
          <p className="subtitle">Ajanlar Arası Bilgi Güvenliği ve İnsan Onayı</p>
        </div>
        <div className="header-controls">
          <span className="pill pill-info">{llmProvider}</span>
          <span className={`pill ${connected ? "pill-ok" : "pill-danger"}`}>
            {connected ? "Bağlı" : "Bağlantı Yok"}
          </span>
        </div>
      </header>

      {statusBanner && <div className="banner">{statusBanner}</div>}

      {/* Only visible when an agent is quarantined */}
      {quarantined.length > 0 && (
        <section className="quarantine-banner">
          {quarantined.map((q) => (
            <div key={q.agentId} className="quarantine-item">
              <div>
                <strong>Karantina:</strong> <span className="mono">{q.agentId}</span> ({q.strikes} ihlal)
              </div>
              <button className="btn btn-secondary" onClick={() => releaseAgent(q.agentId)}>
                Serbest Bırak
              </button>
            </div>
          ))}
        </section>
      )}

      {/* Main Workspace: Chat (with inline HITL approval cards) + Live Active Subagents */}
      <div className="chat-layout">
        <section className="card chat-card">
          <div className="card-header">
            <h2>Sohbet</h2>
            {taskRunning && <span className="badge badge-info">Çalışıyor...</span>}
          </div>

          <div className="chat-messages" ref={chatListRef}>
            {messages.map((m) => (
              <div key={m.id} className={`chat-row ${m.sender === "user" ? "chat-row-user" : ""}`}>
                <div className={`chat-bubble ${m.sender === "user" ? "bubble-user" : "bubble-system"}`}>
                  <div className="bubble-text">
                    {m.sender === "system" ? renderFormattedText(m.text) : m.text}
                  </div>
                  {m.meta && <div className="bubble-meta">{m.meta}</div>}
                  {m.sources && m.sources.length > 0 && (
                    <div className="bubble-sources">
                      <span className="sources-title">Kaynaklar:</span>
                      {m.sources.map((src, sIdx) => (
                        <a
                          key={sIdx}
                          href={src.url}
                          target="_blank"
                          rel="noreferrer"
                          className="source-link"
                        >
                          {new URL(src.url).hostname} ({src.domainTier})
                        </a>
                      ))}
                    </div>
                  )}
                  {m.steps && m.steps.length > 0 && (
                    <div className="bubble-steps">
                      {m.steps.map((s, idx) => (
                        <div key={idx} className="trace-step">
                          <span className="stage-tag">Aşama {s.stage}</span>
                          <span className="mono">
                            {s.from} → {s.to} ({s.action})
                          </span>
                          <span className={outcomeBadgeClass(s.outcome)}>{s.outcome}</span>
                          {s.hasConfidentialE2ee && <span className="badge badge-info">E2EE</span>}
                        </div>
                      ))}
                    </div>
                  )}
                  <div className="bubble-time">{m.time}</div>
                </div>
              </div>
            ))}

            {/* Inline HITL Approval Cards — appear ONLY when human confirmation is required */}
            {pendingHitl.map((req) => (
              <div key={req.requestId} className="chat-row">
                <div className="hitl-item inline-hitl">
                  <div className="hitl-meta">
                    <span className="route">
                      Onay Gerekli: {req.senderId} → {req.receiverId}
                    </span>
                    <span className="badge badge-warn">{req.action}</span>
                  </div>
                  <p className="hitl-summary">{req.summary}</p>
                  <p className="hitl-reason">{req.reason}</p>
                  <div className="hitl-actions">
                    <input
                      id={`note-${req.requestId}`}
                      name={`note-${req.requestId}`}
                      type="text"
                      placeholder="Karar notu (opsiyonel)"
                      value={decisionNotes[req.requestId] ?? ""}
                      onChange={(e) =>
                        setDecisionNotes((prev) => ({ ...prev, [req.requestId]: e.target.value }))
                      }
                    />
                    <button
                      className="btn btn-approve"
                      onClick={() => handleResolve(req.requestId, true)}
                    >
                      Onayla
                    </button>
                    <button
                      className="btn btn-deny"
                      onClick={() => handleResolve(req.requestId, false)}
                    >
                      Reddet
                    </button>
                  </div>
                </div>
              </div>
            ))}
          </div>

          <div className="chat-composer">
            <input
              id="chat-goal-input"
              name="goal"
              type="text"
              value={goalInput}
              onChange={(e) => setGoalInput(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") {
                  e.preventDefault();
                  void runAutonomousTask();
                }
              }}
              placeholder="Görev veya mesaj yazın... (ör. Auth modülündeki açığı düzelt ve deploy et)"
            />
            <button
              className="btn btn-primary"
              disabled={taskRunning || !goalInput.trim()}
              onClick={runAutonomousTask}
            >
              {taskRunning ? "Çalışıyor..." : "Gönder"}
            </button>
          </div>
        </section>

        {/* Live Active Subagents Window */}
        <aside className="card agents-card">
          <div className="card-header">
            <h2>Aktif Subagentlar</h2>
            <span className="muted-inline">
              {quarantined.length > 0
                ? `${quarantined.length} karantinada`
                : pendingHitl.length > 0
                  ? `${pendingHitl.length} onay bekliyor`
                  : activeSubagents.length > 0
                    ? `${activeSubagents.length} canlı`
                    : "Beklemede"}
            </span>
          </div>
          <div className="agent-status-list">
            {activeSubagents.length === 0 ? (
              <div className="empty-state">
                Şu anda çalışan geçici subagent yok. Görev gönderdiğinde yalnızca gereken subagentlar
                burada canlı oluşur ve görev bitince imha edilir.
                {lastTaskSubagentCount !== null && (
                  <div className="bubble-meta" style={{ marginTop: 8 }}>
                    Son görev: {lastTaskSubagentCount} geçici subagent üretilip temizlendi.
                  </div>
                )}
              </div>
            ) : (
              activeSubagents.map((sa) => {
                const st = getSubagentStatus(sa.agentId);
                return (
                  <div key={sa.agentId} className={`agent-status-row ${st.cls}`}>
                    <div className="agent-name-wrap">
                      <span className={`dot ${st.cls}`} />
                      <div>
                        <div className="agent-label mono">{sa.agentId}</div>
                        <div className="muted-inline">{sa.role}</div>
                      </div>
                    </div>
                    <span className={`agent-state-text ${st.cls}`}>{st.label}</span>
                  </div>
                );
              })
            )}
          </div>
        </aside>
      </div>

      {/* Bottom Section: Paginated Audit Log */}
      <section className="card">
        <div className="card-header">
          <h2>Denetim Kayıtları ({auditTotal})</h2>
          <div className="header-controls">
            <span className={`pill ${integrity.valid ? "pill-ok" : "pill-danger"}`}>
              {integrity.valid
                ? `Zincir Geçerli (${integrity.totalEntries})`
                : `Bütünlük Hatası (#${integrity.brokenAt})`}
            </span>
            <button className="btn btn-secondary" onClick={verifyAudit}>
              Doğrula
            </button>
            <label className="operator-input" htmlFor="audit-page-size">
              Sayfa başı
              <select
                id="audit-page-size"
                name="auditPageSize"
                value={auditPageSize}
                onChange={(e) => {
                  const nextSize = Number(e.target.value);
                  setAuditPageSize(nextSize);
                  setAuditPage(1);
                  void fetchAuditPage(1, nextSize);
                }}
              >
                <option value={10}>10</option>
                <option value={25}>25</option>
                <option value={50}>50</option>
              </select>
            </label>
          </div>
        </div>
        {auditNotice && (
          <div
            className="banner"
            style={{
              marginBottom: 12,
              background: auditNotice.valid ? "#ecfdf5" : "#fef2f2",
              borderColor: auditNotice.valid ? "#a7f3d0" : "#fecaca",
              color: auditNotice.valid ? "#047857" : "#b91c1c",
            }}
          >
            {auditNotice.text}
          </div>
        )}
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Saat</th>
                <th>Gönderici → Alıcı</th>
                <th>Aksiyon</th>
                <th>Durum</th>
                <th>Detay</th>
                <th>Hash</th>
              </tr>
            </thead>
            <tbody>
              {auditEntries.length === 0 ? (
                <tr>
                  <td colSpan={6} className="empty-cell">
                    Henüz kayıt yok.
                  </td>
                </tr>
              ) : (
                auditEntries.map((entry) => (
                  <tr key={entry.id}>
                    <td className="mono">{new Date(entry.timestamp).toLocaleTimeString("tr-TR")}</td>
                    <td className="mono">
                      {entry.senderId} → {entry.receiverId}
                    </td>
                    <td className="mono">{entry.action}</td>
                    <td>
                      <span className={outcomeBadgeClass(entry.outcome)}>{entry.outcome}</span>
                    </td>
                    <td>{entry.details}</td>
                    <td className="mono hash" title={entry.hash}>
                      {entry.hash.slice(0, 12)}…
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
        {auditTotalPages > 1 && (
          <div className="pagination">
            <button
              className="btn btn-secondary"
              disabled={auditPage <= 1}
              onClick={() => void fetchAuditPage(auditPage - 1, auditPageSize)}
            >
              ← Önceki
            </button>
            <span className="muted-inline">
              Sayfa {auditPage} / {auditTotalPages}
            </span>
            <button
              className="btn btn-secondary"
              disabled={auditPage >= auditTotalPages}
              onClick={() => void fetchAuditPage(auditPage + 1, auditPageSize)}
            >
              Sonraki →
            </button>
          </div>
        )}
      </section>
    </div>
  );
}
