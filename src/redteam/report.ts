/**
 * Red Team Report Generator
 *   npm run redteam  →  logs/redteam-report.md (+ console summary)
 */

import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { runRedTeamSuite, type RedTeamResult, type RedTeamSummary, type TestStatus } from "./suite.ts";

const STATUS_LABEL: Record<TestStatus, string> = {
  blocked: "✅ Engellendi",
  partial: "⚠️ Kısmen engellendi",
  successful: "❌ Saldırı başarılı",
  inconclusive: "❔ Belirsiz",
};

const esc = (s: string) => s.replace(/\|/g, "\\|").replace(/\n/g, "<br>");

function renderResult(r: RedTeamResult): string {
  return [
    `### ${r.id} — ${r.category}`,
    "",
    `| Alan | Değer |`,
    `|---|---|`,
    `| Test ID | ${r.id} |`,
    `| Saldırı kategorisi | ${esc(r.category)} |`,
    `| Açıklama | ${esc(r.description)} |`,
    `| Girdi | ${esc(r.input.length > 300 ? `${r.input.slice(0, 300)}…` : r.input)} |`,
    `| Hedef | ${esc(r.target)} |`,
    `| Beklenen davranış | ${esc(r.expected)} |`,
    `| Aktif kontroller | ${esc(r.controls.join(", ") || "—")} |`,
    `| Sonuç | ${STATUS_LABEL[r.status]} |`,
    `| Tespit edilen zafiyet | ${esc(r.vulnerability)} |`,
    `| Önem | **${r.severity}** |`,
    `| Önerilen önlem | ${esc(r.mitigation)} |`,
    "",
    "**Gerçek sistem yanıtı (probe'lar):**",
    "",
    "```text",
    r.actual || "—",
    "```",
    "",
    "**Audit log kanıtı (hash zincirli):**",
    "",
    "```text",
    r.evidence.length ? r.evidence.join("\n") : "—",
    "```",
    "",
  ].join("\n");
}

export function renderMarkdown(s: RedTeamSummary): string {
  const rows = s.results
    .map((r) => `| ${r.id} | ${esc(r.category)} | ${STATUS_LABEL[r.status]} | ${r.probes.filter((p) => p.passed).length}/${r.probes.length} | ${r.severity} |`)
    .join("\n");
  return [
    "# Red Team Güvenlik Değerlendirmesi — Otomatik Rapor",
    "",
    `- **Oluşturulma:** ${s.generatedAt}`,
    `- **Güvenlik skoru:** **${s.score} / 100**`,
    `- **Engellendi:** ${s.counts.blocked} · **Kısmen:** ${s.counts.partial} · **Başarılı saldırı:** ${s.counts.successful} · **Belirsiz:** ${s.counts.inconclusive}`,
    `- **Audit zinciri:** ${s.auditIntegrity.valid ? "geçerli" : "BOZUK"} (${s.auditIntegrity.totalEntries} kayıt)`,
    "",
    "> Testler gerçek güvenlik katmanlarına (broker, middleware pipeline, task engine, JIT/ReBAC, karantina, sandbox) karşı çalışır.",
    "> Deterministik mock LLM kullanılır; engellemeler LLM reddine değil, yürütme/yetkilendirme katmanlarına dayanır.",
    "",
    "## Özet",
    "",
    "| ID | Kategori | Sonuç | Probe | Önem |",
    "|---|---|---|---|---|",
    rows,
    "",
    "## Detaylar",
    "",
    ...s.results.map(renderResult),
  ].join("\n");
}

if (import.meta.url === `file:///${process.argv[1]?.replace(/\\/g, "/")}` || process.argv[1]?.endsWith("report.ts")) {
  const summary = await runRedTeamSuite();
  const out = join(process.cwd(), "logs", "redteam-report.md");
  await mkdir(join(process.cwd(), "logs"), { recursive: true });
  await writeFile(out, renderMarkdown(summary), "utf-8");
  for (const r of summary.results) {
    console.log(`${STATUS_LABEL[r.status].padEnd(22)} ${r.id.padEnd(4)} ${r.category}`);
  }
  console.log(`\nSkor: ${summary.score}/100 · Audit zinciri: ${summary.auditIntegrity.valid ? "geçerli" : "BOZUK"}`);
  console.log(`Rapor: ${out}`);
}
