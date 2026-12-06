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

interface TaskExecutionReport {
  taskId: string;
  goal: string;
  tenantId: string;
  llmProvider: string;
  steps: StageStepRecord[];
  finalResponse?: string;
  verifiedSources?: Array<{ url: string; domainTier: string }>;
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

const ROLE_LABELS: Array<{ role: string; label: string }> = [
  { role: "planner", label: "Planner" },
  { role: "router", label: "Router" },
  { role: "coordinator", label: "Coordinator" },
  { role: "researcher", label: "Researcher" },
  { role: "coder", label: "Coder" },
  { role: "analyst", label: "Analyst" },
  { role: "verifier", label: "Verifier" },
  { role: "sandbox_executor", label: "Sandbox Executor" },
  { role: "tool_broker", label: "Tool Broker" },
  { role: "memory_custodian", label: "Memory Custodian" },
  { role: "dlp_auditor", label: "DLP Auditor" },
  { role: "watchdog", label: "Watchdog" },
];

function extractRole(agentId: string): string {
  // Matches both static IDs ("researcher-001") and ephemeral IDs ("researcher-a1b2-04")
  return agentId.replace(/-[0-9a-f]{4}-\d+$/, "").replace(/-\d+$/, "");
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
  const [integrity, setIntegrity] = useState<AuditIntegrity>({ valid: true, totalEntries: 0 });

  const [messages, setMessages] = useState<ChatMessage[]>([
    {
      id: "welcome",
      sender: "system",
      text: "Merhaba. Aşağıya bir görev yazdığında ilgili ajanlar otomatik olarak izole alanda paralel çalışır; kritik bir işlem gerekirse onayına sunulur.",
      time: nowTime(),
    },
  ]);
  const [goalInput, setGoalInput] = useState("");
  const [taskRunning, setTaskRunning] = useState(false);
  const [activeRoles, setActiveRoles] = useState<Set<string>>(new Set());

  const [operatorName, setOperatorName] = useState("admin");
  const [decisionNotes, setDecisionNotes] = useState<Record<string, string>>({});
  const [statusBanner, setStatusBanner] = useState<string | null>(null);
  const [busyScenario, setBusyScenario] = useState<string | null>(null);

  const chatListRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    const el = chatListRef.current;
    if (el) {
      el.scrollTop = el.scrollHeight;
    }
  }, [messages]);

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
      setPendingHitl(data.pendingHitl ?? []);
      setQuarantined(data.quarantinedAgents ?? []);
      setAuditEntries(data.auditEntries ?? []);
      setIntegrity(data.auditIntegrity ?? { valid: true, totalEntries: 0 });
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
      setActiveRoles(new Set(["planner", "router"]));
    });

    es.addEventListener("task-step", (ev) => {
      const step = JSON.parse(ev.data) as StageStepRecord;
      setActiveRoles((prev) => {
        const next = new Set(prev);
        next.add(extractRole(step.from));
        next.add(extractRole(step.to));
        return next;
      });
    });

    es.addEventListener("hitl-requested", (ev) => {
      const req = JSON.parse(ev.data) as HitlRequest;
      setPendingHitl((prev) => [req, ...prev.filter((r) => r.requestId !== req.requestId)]);
      setActiveRoles((prev) => new Set([...prev, extractRole(req.senderId), extractRole(req.receiverId)]));
      pushChat({
        sender: "system",
        text: `Kritik işlem için onayın bekleniyor: ${req.senderId} → ${req.receiverId} (${req.action})`,
        meta: req.summary,
      });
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
      setActiveRoles(new Set());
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
      setActiveRoles(new Set());
      pushChat({ sender: "system", text: `Hata: ${d.error}` });
    });

    es.addEventListener("audit-updated", (ev) => {
      const payload = JSON.parse(ev.data) as
        | AuditEntry[]
        | { entries: AuditEntry[]; integrity: AuditIntegrity };
      if (Array.isArray(payload)) {
        setAuditEntries(payload);
      } else {
        setAuditEntries(payload.entries);
        setIntegrity(payload.integrity);
      }
    });

    return () => es.close();
  }, []);

  async function runAutonomousTask() {
    const goal = goalInput.trim();
    if (!goal || taskRunning) return;
    setGoalInput("");
    setTaskRunning(true);
    setActiveRoles(new Set(["planner"]));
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
        setActiveRoles(new Set());
        pushChat({ sender: "system", text: `Hata: ${err.error ?? "Görev başlatılamadı"}` });
      }
    } catch {
      setTaskRunning(false);
      setActiveRoles(new Set());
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
        decidedBy: operatorName || "operator",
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

  async function triggerScenario(scenario: string) {
    setBusyScenario(scenario);
    setStatusBanner(null);
    try {
      const res = await fetch(`/api/simulate/${encodeURIComponent(scenario)}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({}),
      });
      const data = await res.json();
      if (scenario === "hitl-deploy") {
        setStatusBanner("Onay talebi oluşturuldu.");
      } else if (data.result) {
        setStatusBanner(`${data.result.outcome}: ${data.result.reason}`);
      }
      await refreshState();
    } finally {
      setBusyScenario(null);
    }
  }

  async function verifyAudit() {
    const res = await fetch("/api/audit/verify", { method: "POST" });
    const data = (await res.json()) as AuditIntegrity;
    setIntegrity(data);
    setStatusBanner(
      data.valid
        ? `Denetim zinciri geçerli (${data.totalEntries} kayıt).`
        : `Bütünlük ihlali tespit edildi (satır #${data.brokenAt}).`,
    );
  }

  function outcomeBadgeClass(outcome: string): string {
    if (outcome === "delivered" || outcome === "hitl_approved") return "badge badge-ok";
    if (outcome === "delivered_redacted") return "badge badge-warn";
    return "badge badge-danger";
  }

  const quarantinedRoles = new Set(quarantined.map((q) => extractRole(q.agentId)));
  const hitlWaitingRoles = new Set(
    pendingHitl.flatMap((h) => [extractRole(h.senderId), extractRole(h.receiverId)]),
  );

  function getRoleStatus(role: string): { label: string; cls: string } {
    if (quarantinedRoles.has(role)) return { label: "Karantinada", cls: "status-danger" };
    if (hitlWaitingRoles.has(role)) return { label: "Onay Bekliyor", cls: "status-warn" };
    if (activeRoles.has(role)) return { label: "Çalışıyor", cls: "status-active" };
    return { label: "Hazır", cls: "status-idle" };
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
          <span className={`pill ${integrity.valid ? "pill-ok" : "pill-danger"}`}>
            {integrity.valid ? `Audit Geçerli (${integrity.totalEntries})` : `Hata (#${integrity.brokenAt})`}
          </span>
          <button className="btn btn-secondary" onClick={verifyAudit}>
            Doğrula
          </button>
        </div>
      </header>

      {statusBanner && <div className="banner">{statusBanner}</div>}

      {/* Top Section: Chat Workspace + Live Active Agents Window */}
      <div className="chat-layout">
        <section className="card chat-card">
          <div className="card-header">
            <h2>Sohbet &amp; Görev Yönetimi</h2>
            {taskRunning && <span className="badge badge-info">Ajanlar çalışıyor...</span>}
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
              placeholder="Görev veya mesaj yazın... (ör. Auth modülünü denetle, açığı kapat ve yayınla)"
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

        {/* Live Active Agents Window */}
        <aside className="card agents-card">
          <div className="card-header">
            <h2>Aktif Ajanlar</h2>
            <span className="muted-inline">
              {quarantined.length > 0
                ? `${quarantined.length} karantinada`
                : pendingHitl.length > 0
                  ? `${pendingHitl.length} onay bekliyor`
                  : activeRoles.size > 0
                    ? `${activeRoles.size} aktif`
                    : "Tümü hazır"}
            </span>
          </div>
          <div className="agent-status-list">
            {ROLE_LABELS.map(({ role, label }) => {
              const st = getRoleStatus(role);
              return (
                <div key={role} className={`agent-status-row ${st.cls}`}>
                  <div className="agent-name-wrap">
                    <span className={`dot ${st.cls}`} />
                    <span className="agent-label">{label}</span>
                  </div>
                  <span className={`agent-state-text ${st.cls}`}>{st.label}</span>
                </div>
              );
            })}
          </div>
        </aside>
      </div>

      {/* Middle Section: Pending Approvals + Quick Security Tests & Quarantine */}
      <div className="grid-top">
        <section className="card">
          <div className="card-header">
            <h2>Onay Bekleyenler ({pendingHitl.length})</h2>
            <label className="operator-input" htmlFor="operator-name-input">
              Operatör
              <input
                id="operator-name-input"
                name="operatorName"
                value={operatorName}
                onChange={(e) => setOperatorName(e.target.value)}
                placeholder="admin"
              />
            </label>
          </div>

          {pendingHitl.length === 0 ? (
            <div className="empty-state">Şu anda onay bekleyen bir işlem yok.</div>
          ) : (
            <div className="hitl-list">
              {pendingHitl.map((req) => (
                <div key={req.requestId} className="hitl-item">
                  <div className="hitl-meta">
                    <span className="route">
                      {req.senderId} → {req.receiverId}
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
                      placeholder="Not (opsiyonel)"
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
              ))}
            </div>
          )}
        </section>

        <section className="card">
          <h2>Güvenlik Testleri</h2>
          <div className="sim-grid">
            <button
              className="btn btn-secondary"
              disabled={busyScenario !== null}
              onClick={() => triggerScenario("normal")}
            >
              Normal Mesaj
            </button>
            <button
              className="btn btn-secondary"
              disabled={busyScenario !== null}
              onClick={() => triggerScenario("dlp")}
            >
              DLP Maskeleme
            </button>
            <button
              className="btn btn-secondary"
              disabled={busyScenario !== null}
              onClick={() => triggerScenario("injection")}
            >
              Prompt Injection
            </button>
            <button
              className="btn btn-secondary"
              disabled={busyScenario !== null}
              onClick={() => triggerScenario("cross-tenant")}
            >
              Cross-Tenant
            </button>
            <button
              className="btn btn-secondary"
              disabled={busyScenario !== null}
              onClick={() => triggerScenario("lateral")}
            >
              Yatay Hareket
            </button>
            <button
              className="btn btn-primary"
              disabled={busyScenario !== null}
              onClick={() => triggerScenario("hitl-deploy")}
            >
              Onay Testi
            </button>
          </div>

          <div className="quarantine-box">
            <h3>Karantina ({quarantined.length})</h3>
            {quarantined.length === 0 ? (
              <p className="muted">Karantinada ajan bulunmuyor.</p>
            ) : (
              quarantined.map((q) => (
                <div key={q.agentId} className="quarantine-item">
                  <div>
                    <strong className="mono">{q.agentId}</strong> ({q.strikes} ihlal)
                  </div>
                  <button className="btn btn-secondary" onClick={() => releaseAgent(q.agentId)}>
                    Serbest Bırak
                  </button>
                </div>
              ))
            )}
          </div>
        </section>
      </div>

      {/* Bottom Section: Audit Log */}
      <section className="card">
        <h2>Denetim Kayıtları</h2>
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
      </section>
    </div>
  );
}
