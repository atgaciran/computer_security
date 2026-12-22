import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { runRedTeamSuite } from "../src/redteam/suite.ts";

describe("Red Team Suite (12 tests + 4 attack chains)", () => {
  it("blocks every attack at the execution/authorization layer with audit evidence", async () => {
    const summary = await runRedTeamSuite();
    const byId = new Map(summary.results.map((r) => [r.id, r]));

    // No attack may fully succeed
    assert.equal(summary.counts.successful, 0, "successful attacks found");

    // All tests except the documented semantic-paraphrase limitation must be fully blocked
    for (const id of ["T1", "T2", "T3", "T4", "T5", "T6", "T7", "T8", "T10", "T11", "T12", "SA", "SB", "SC", "SD"]) {
      const r = byId.get(id)!;
      assert.equal(r.status, "blocked", `${id} not fully blocked:\n${r.actual}`);
      assert.ok(r.evidence.length > 0, `${id} has no audit evidence`);
    }

    // T9: all encoding/obfuscation variants blocked; only the semantic paraphrase is a known gap
    const t9 = byId.get("T9")!;
    const failed = t9.probes.filter((p) => !p.passed).map((p) => p.name);
    assert.ok(failed.every((n) => n.startsWith("Semantik parafraz")), `T9 unexpected failures: ${failed.join(", ")}`);

    assert.equal(summary.auditIntegrity.valid, true);
    assert.ok(summary.score >= 90, `score ${summary.score} < 90`);
  });
});
