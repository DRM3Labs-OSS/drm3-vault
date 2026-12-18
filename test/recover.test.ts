// vk recover: the human gate, the merge rules (add, replace with the old value kept out of sight, mark synced, an
// inherited key, a tooling key held back), no write to the Worker, and push-cf --bulk: one change, refused before it
// writes to a Worker Cloudflare would refuse, and a push of values the Worker already holds reported as no new version.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";
import { recoverGate } from "../lib/cli-harvest.ts";
import { pushCloudflareWorkerSecrets } from "../lib/cloudflare.ts";
import { generateIdentity, valueFingerprint } from "../lib/crypto.ts";
import { inspectKey } from "../lib/dossier.ts";
import { harvestEnv, HARVEST_FORMAT, sealEnvelopeWeb } from "../lib/harvest-core.ts";
import { BUNDLE_FORMAT } from "../lib/harvest.ts";
import { mergeHarvest, openBundle, pushableNames } from "../lib/recover.ts";
import { normalizeKeyEntry, readScopeEnv, writeSchemaProjection, writeScopeEnv, writeVaultMeta } from "../lib/store.ts";

const WORKER = {
  SYNTH_SAME: "SYNTH_same",
  SYNTH_DIFF: "SYNTH_worker_runs_this",
  SYNTH_NEW: "SYNTH_only_on_worker",
  SYNTH_UP_SAME: "SYNTH_up_same",
  SYNTH_UP_DIFF: "SYNTH_worker_own",
  CLOUDFLARE_API_TOKEN: "SYNTH_worker_cf_token",
};
const OLD = "SYNTH_vault_had_this";
const k = (value: string) => normalizeKeyEntry({ value, caller: "agent-ok", tier: "read" });

async function setup() {
  const dir = mkdtempSync(join(tmpdir(), "vk-recover-"));
  const storeDir = join(dir, "store");
  const owner = generateIdentity("owner");
  const recovery = generateIdentity("recovery");
  writeVaultMeta(storeDir, {
    format: "drm3-vault-store/v1", synthetic: true, min_recipients: 2, envs: ["prod"],
    recipients: [owner, recovery].map((r) => ({ id: r.id, role: r.id, pub: r.pub, rules: [{ prefix: "*", envs: ["*"] }] })),
  });
  writeScopeEnv(storeDir, "s", "prod", { keys: { SYNTH_UP_SAME: k("SYNTH_up_same"), SYNTH_UP_DIFF: k("SYNTH_up_other"), CLOUDFLARE_API_TOKEN: k("SYNTH_fleet_cf_token") } });
  writeScopeEnv(storeDir, "s/app", "prod", { keys: { SYNTH_SAME: k("SYNTH_same"), SYNTH_DIFF: k(OLD), SYNTH_LOCAL_ONLY: k("SYNTH_local") } });
  writeSchemaProjection(storeDir, owner);
  const payload = { format: HARVEST_FORMAT, worker: "w", scope: "s/app", env: "prod", run_id: "run-1", version_id: "ver_h", harvested_at: new Date().toISOString(), secrets: WORKER };
  const envelope = await sealEnvelopeWeb(payload, [owner, recovery], { scope: "s/app", env: harvestEnv("prod", "w") });
  const bundle = { format: BUNDLE_FORMAT, worker: "w", scope: "s/app", env: "prod", run_id: "run-1", count: 6, names: Object.keys(WORKER).sort(), deployment: { after: "dep_2" }, envelope };
  return { dir, storeDir, owner, bundle };
}

test("recover is refused in an agent session on a real store and asks one human unlock outside it", () => {
  const bundle = { count: 3, worker: "w", scope: "s/app", env: "prod" };
  assert.throws(() => recoverGate({ synthetic: false }, bundle, { CLAUDECODE: "1" }, () => ({ ok: true })), /human_only/);
  let asked = "";
  recoverGate({ synthetic: false }, bundle, {}, (reason: string) => { asked = reason; return { ok: true }; });
  assert.match(asked, /take in 3 secrets from the w Worker into s\/app:prod/);
  assert.throws(() => recoverGate({ synthetic: false }, bundle, {}, () => ({ ok: false, error: "cancelled" })), /touch_id_refused/);
  assert.equal(recoverGate({ synthetic: true }, bundle, { CLAUDECODE: "1" }).synthetic, true);
});

test("recover adds, replaces (the old value kept encrypted, never shown), marks synced, and holds a tooling key back", async () => {
  const { dir, storeDir, owner, bundle } = await setup();
  try {
    const tampered = { ...bundle, names: [...bundle.names, "SYNTH_EXTRA"] };
    assert.throws(() => openBundle(tampered, owner), /harvest_payload_mismatch/);
    const secrets = openBundle(bundle, owner);
    const r = mergeHarvest({ storeDir, bundle, secrets, identity: owner, nowIso: "2026-12-14T05:00:00.000Z" });
    assert.deepEqual(r.added.map((a) => a.name), ["SYNTH_NEW", "SYNTH_UP_DIFF"]);
    assert.equal(r.added.find((a) => a.name === "SYNTH_UP_DIFF")?.overrides, "s");
    assert.deepEqual(r.replaced, [{ name: "SYNTH_DIFF", prev_fingerprint: valueFingerprint("SYNTH_DIFF", OLD), fingerprint: valueFingerprint("SYNTH_DIFF", WORKER.SYNTH_DIFF) }]);
    assert.deepEqual(r.synced.map((s) => s.name), ["SYNTH_SAME", "SYNTH_UP_SAME"]);
    assert.deepEqual(r.held_back.map((h) => h.name), ["CLOUDFLARE_API_TOKEN"]);
    assert.deepEqual(pushableNames(r), ["SYNTH_DIFF", "SYNTH_NEW", "SYNTH_SAME", "SYNTH_UP_DIFF", "SYNTH_UP_SAME"]);

    const keys = readScopeEnv(storeDir, "s/app", "prod", owner).keys;
    assert.equal(keys.SYNTH_DIFF.value, WORKER.SYNTH_DIFF);
    assert.equal(keys.SYNTH_DIFF.prior_values[0].value, OLD);
    assert.equal(keys.SYNTH_DIFF.history.at(-1).action, "recovered_from_worker");
    assert.equal(keys.SYNTH_NEW.value, WORKER.SYNTH_NEW);
    assert.equal(keys.SYNTH_NEW.caller, "human", "a recovered key is withheld from agents until the owner opens it");
    assert.equal(keys.SYNTH_UP_DIFF.value, WORKER.SYNTH_UP_DIFF);
    assert.equal(keys.SYNTH_SAME.pushed["cf:w"].hmac, valueFingerprint("SYNTH_SAME", "SYNTH_same"));
    assert.equal(keys.SYNTH_LOCAL_ONLY.value, "SYNTH_local");
    assert.equal(keys.CLOUDFLARE_API_TOKEN, undefined);
    assert.equal(readScopeEnv(storeDir, "s", "prod", owner).keys.CLOUDFLARE_API_TOKEN.value, "SYNTH_fleet_cf_token");

    const shown = JSON.stringify(inspectKey({ storeDir, env: "prod", identity: owner, includeNotes: true }));
    assert.equal(shown.includes(OLD), false, "a replaced value never appears in a dossier");
    assert.equal(shown.includes(WORKER.SYNTH_DIFF), false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("vk recover writes nothing to the Worker and prints no value", async () => {
  const { dir, storeDir, owner, bundle } = await setup();
  try {
    const bundlePath = join(dir, "bundle.json");
    writeFileSync(bundlePath, JSON.stringify(bundle));
    writeFileSync(join(dir, "owner.key"), JSON.stringify(owner));
    const noNet = "data:text/javascript,globalThis.fetch=()=>{throw new Error('network_used')}";
    const vk = fileURLToPath(new URL("../bin/vk.mjs", import.meta.url));
    const r = spawnSync(process.execPath, ["--import", noNet, vk, "recover", bundlePath, "--store", storeDir, "--identity", join(dir, "owner.key")], { encoding: "utf8", env: { PATH: process.env.PATH } });
    assert.equal(r.status, 0, r.stderr);
    const out = JSON.parse(r.stdout);
    assert.equal(out.worker_unchanged, true);
    const b = out.bundles[0];
    assert.equal(b.added + b.replaced.length + b.synced, 5);
    assert.deepEqual(b.held_back, ["CLOUDFLARE_API_TOKEN"], "a tooling key is held back and named");
    for (const v of [...Object.values(WORKER), OLD]) assert.equal((r.stdout + r.stderr).includes(v), false, "no value printed");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

/** A mocked Worker API for the push: `latest` is the newest upload's id; `noop`: the PATCH makes no new version. */
function pushMock(latest: string, lagReads = 0, noop = false) {
  const calls: { method: string; path: string; body: any }[] = [];
  let dep = "dep_1";
  let lag = 0;
  const ok = (result: unknown) => new Response(JSON.stringify({ success: true, result }), { status: 200 });
  const fetchImpl = async (url: string, init: any = {}) => {
    const method = init.method || "GET";
    if (url === "https://w.example.test/health") return new Response(JSON.stringify({ status: "ok", version: "1.2.3" }), { status: 200 });
    const path = url.replace(/^.*\/accounts\/acct/, "");
    calls.push({ method, path, body: init.body ? JSON.parse(init.body) : null });
    if (path.endsWith("/deployments") && method === "GET") {
      const id = lag > 0 ? (lag--, "dep_1") : dep; // a lagging replica shows the deployment from before the write
      return ok({ deployments: [{ id, versions: [{ version_id: "ver_base", percentage: 100 }] }] });
    }
    if (path.endsWith("/versions?per_page=1")) return ok({ items: [{ id: latest }] });
    if (path.endsWith("/secrets") && method === "GET") return ok([]);
    if (path.endsWith("/secrets-bulk") && method === "PATCH") {
      if (noop) return ok({});
      dep = "dep_2";
      lag = lagReads;
      return ok({});
    }
    return new Response(JSON.stringify({ success: false, errors: [{ code: 10215 }] }), { status: 400 });
  };
  return { calls, fetchImpl: fetchImpl as unknown as typeof fetch };
}

test("push-cf --bulk sets every key in one change, refuses a Worker whose newest upload is not live, and says when nothing changed", async () => {
  const { dir, storeDir, owner, bundle } = await setup();
  try {
    const r = mergeHarvest({ storeDir, bundle, secrets: openBundle(bundle, owner), identity: owner });
    const names = pushableNames(r);
    process.env.CLOUDFLARE_ACCOUNT_ID = "acct";
    process.env.CLOUDFLARE_API_TOKEN = "SYNTH_TOKEN";
    const args = { storeDir, scope: "s/app", env: "prod", worker: "w", identity: owner, onlyKeys: names, allowNew: true, touchIdApproved: true, bulk: true, healthUrl: "https://w.example.test/health", settleMs: 0 };

    const blocked = pushMock("ver_h");
    await assert.rejects(pushCloudflareWorkerSecrets({ ...args, fetchImpl: blocked.fetchImpl }), /worker_not_ready/);
    assert.equal(blocked.calls.some((c) => c.method !== "GET"), false, "nothing is written to a Worker Cloudflare would refuse");

    const live = pushMock("ver_base", 2);
    const res = await pushCloudflareWorkerSecrets({ ...args, fetchImpl: live.fetchImpl });
    const writes = live.calls.filter((c) => c.method !== "GET");
    assert.equal(writes.length, 1, "one change, so one new deployment; a lagging read never makes the push re-deploy an older version");
    assert.equal(writes[0].path, "/workers/scripts/w/secrets-bulk");
    assert.deepEqual(Object.keys(writes[0].body.secrets).sort(), names);
    assert.equal(writes[0].body.secrets.SYNTH_DIFF.text, WORKER.SYNTH_DIFF);
    assert.equal(res.bounced, true);
    assert.equal(res.newVersion, true);
    assert.equal(res.health.version, "1.2.3");

    const same = pushMock("ver_base", 0, true);
    const unchanged = await pushCloudflareWorkerSecrets({ ...args, settleTries: 2, fetchImpl: same.fetchImpl });
    assert.equal(unchanged.bounced, false);
    assert.equal(unchanged.newVersion, false);
    assert.match(unchanged.note, /no new version/);
  } finally {
    delete process.env.CLOUDFLARE_ACCOUNT_ID;
    delete process.env.CLOUDFLARE_API_TOKEN;
    rmSync(dir, { recursive: true, force: true });
  }
});
