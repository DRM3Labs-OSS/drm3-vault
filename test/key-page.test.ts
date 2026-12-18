// The key page: the serve log keeps names and never a value, and the audit names each key's gaps.
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { auditRows, keyGaps, lastRotated, renderAudit } from "../lib/audit.ts";
import { lastServe, readServes, recordServe, recordServes } from "../lib/key-uses.ts";

const DAY = 86_400_000;
const log = () => join(mkdtempSync(join(tmpdir(), "vk-uses-")), "uses.jsonl");
const dossier = (over = {}) => ({
  key: "SYNTH_TOKEN",
  defined_in: "apps/demo:prod",
  owner: "Demo team",
  issuer: "Demo provider dashboard",
  desc: "Reads the demo feed.",
  policy: { tier: "read" },
  expires_at: null,
  expiry_status: null,
  sync: [],
  history: [{ at: "2026-12-01T00:00:00.000Z", action: "created" }],
  ...over,
});

test("a serve is one line of names in a private file, never a value", () => {
  const p = log();
  recordServe({ keys: ["SYNTH_TOKEN", "not a name=secret"], scope: "apps/demo", program: "/usr/bin/curl", where: "/w" }, p);
  const text = readFileSync(p, "utf8");
  assert.equal(text.trim().split("\n").length, 1);
  assert.doesNotMatch(text, /secret/);
  if (process.platform !== "win32") assert.equal(statSync(p).mode & 0o777, 0o600);
  const [s] = readServes(p);
  assert.deepEqual(s.keys, ["SYNTH_TOKEN"]);
  assert.equal(s.program, "curl");
});

test("an unwritable log never throws", () => {
  assert.doesNotThrow(() => recordServe({ keys: ["SYNTH_TOKEN"] }, "/dev/null/no/such/uses.jsonl"));
});

test("a serve counts for the scope that defines the key, and is counted over 30 days", () => {
  const p = log();
  recordServes(new Map([["SYNTH_TOKEN", "apps"], ["SYNTH_OTHER", "apps/demo"]]), { program: "node" }, p);
  recordServes(new Map([["SYNTH_TOKEN", "apps"]]), { program: "deno" }, p);
  const serves = readServes(p);
  assert.equal(serves.length, 3);
  const last = lastServe(serves, "SYNTH_TOKEN", "apps");
  assert.equal(last?.program, "deno");
  assert.equal(last?.count30d, 2);
  assert.equal(lastServe(serves, "SYNTH_TOKEN", "apps/demo"), null);
  assert.equal(lastServe(serves, "SYNTH_OTHER", "apps/demo")?.count30d, 1);
});

test("gaps: purpose, issuer, holder, expiry, a drifted copy, a year without rotation", () => {
  const now = Date.parse("2026-12-13T00:00:00Z");
  assert.deepEqual(keyGaps(dossier(), null, null, now), []);
  const bare = dossier({ desc: "", issuer: "", owner: "", expiry_status: "expired", sync: [{ target: "cf:x", status: "drifted" }] });
  assert.deepEqual(keyGaps(bare, null, null, now), ["no purpose", "no issuer", "no holder", "expired", "a deployed copy differs"]);
  const old = dossier({ history: [{ at: "2025-11-01T00:00:00.000Z", action: "created" }] });
  assert.deepEqual(keyGaps(old, null, null, now), ["not rotated in 365 days"]);
  const rotated = dossier({ history: [...old.history, { at: "2026-06-01T00:00:00.000Z", action: "rotated" }] });
  assert.equal(lastRotated(rotated.history), "2026-06-01T00:00:00.000Z");
  assert.deepEqual(keyGaps(rotated, null, null, now), []);
});

test("unused is called only once the log covers 90 days, and never for a deployed key", () => {
  const now = Date.parse("2026-12-13T00:00:00Z");
  const since = new Date(now - 100 * DAY).toISOString();
  assert.deepEqual(keyGaps(dossier(), null, new Date(now - 10 * DAY).toISOString(), now), []);
  assert.deepEqual(keyGaps(dossier(), null, since, now), ["unused 90 days and deployed nowhere"]);
  assert.deepEqual(keyGaps(dossier({ sync: [{ target: "cf:x", status: "synced" }] }), null, since, now), []);
  const fresh = { at: new Date(now - DAY).toISOString(), scope: "apps/demo", program: "node", where: "", caller: "", count30d: 1 };
  assert.deepEqual(keyGaps(dossier(), fresh, since, now), []);
});

test("the page lists each key with a gap and counts the rest", () => {
  const serves = [{ at: "2026-12-12T10:00:00.000Z", keys: ["SYNTH_TOKEN"], scope: "apps/demo", program: "node", where: "/w", caller: "agent" }];
  const rows = auditRows([dossier(), dossier({ key: "SYNTH_BARE", desc: "" })], serves, Date.parse("2026-12-13T00:00:00Z"));
  assert.equal(rows[0].last_served?.program, "node");
  assert.deepEqual(rows[1].gaps, ["no purpose"]);
  const text = renderAudit({ env: "prod", log_since: serves[0].at, rows });
  assert.match(text, /SYNTH_BARE/);
  assert.doesNotMatch(text, /^SYNTH_TOKEN/m);
  assert.match(text, /2 keys in prod; 1 with a gap\. Serves on record since 2026-12-12\./);
  assert.match(renderAudit({ env: "prod", log_since: null, rows }, true), /served: {5}2026-12-12 to node in \/w \(1 in 30 days\)/);
});
