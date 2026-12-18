// vk recover over several bundles: one human unlock for the run, one summary line per Worker, a folder's bundles taken
// in oldest first with the ones already taken in skipped, and every refusal before anything is written (a named bundle
// already taken in, a file that is not a bundle, a bundle that does not open with this vault's key).
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";
import { recoverGate } from "../lib/cli-harvest.ts";
import { generateIdentity } from "../lib/crypto.ts";
import { harvestEnv, HARVEST_FORMAT, sealEnvelopeWeb } from "../lib/harvest-core.ts";
import { BUNDLE_FORMAT } from "../lib/harvest.ts";
import { collectBundles, recoverBatch, unlockReason } from "../lib/recover-batch.ts";
import { normalizeKeyEntry, readScopeEnv, writeSchemaProjection, writeScopeEnv, writeVaultMeta } from "../lib/store.ts";

const VK = fileURLToPath(new URL("../bin/vk.mjs", import.meta.url));
const NO_NET = "data:text/javascript,globalThis.fetch=()=>{throw new Error('network_used')}";

async function makeBundle(to: any[], worker: string, scope: string, secrets: Record<string, string>, runId: string, at: string) {
  const payload = { format: HARVEST_FORMAT, worker, scope, env: "prod", run_id: runId, version_id: "ver_h", harvested_at: at, secrets };
  const envelope = await sealEnvelopeWeb(payload, to, { scope, env: harvestEnv("prod", worker) });
  const names = Object.keys(secrets).sort();
  return { format: BUNDLE_FORMAT, worker, scope, env: "prod", run_id: runId, harvested_at: at, count: names.length, names, deployment: { after: "dep_2" }, envelope };
}

async function setup() {
  const dir = mkdtempSync(join(tmpdir(), "vk-recover-batch-"));
  const storeDir = join(dir, "store");
  const owner = generateIdentity("owner");
  const recovery = generateIdentity("recovery");
  writeVaultMeta(storeDir, {
    format: "drm3-vault-store/v1", synthetic: true, min_recipients: 2, envs: ["prod"],
    recipients: [owner, recovery].map((r) => ({ id: r.id, role: r.id, pub: r.pub, rules: [{ prefix: "*", envs: ["*"] }] })),
  });
  writeScopeEnv(storeDir, "c/one", "prod", { keys: { SYNTH_A: normalizeKeyEntry({ value: "SYNTH_a_old", caller: "agent-ok", tier: "read" }) } });
  writeSchemaProjection(storeDir, owner);
  const harvests = join(storeDir, "harvests");
  const put = (worker: string, name: string, b: any) => {
    mkdirSync(join(harvests, worker), { recursive: true });
    writeFileSync(join(harvests, worker, name), JSON.stringify(b));
    return join(harvests, worker, name);
  };
  const keyFile = join(dir, "owner.key");
  writeFileSync(keyFile, JSON.stringify(owner));
  const vk = (...args: string[]) => spawnSync(process.execPath, ["--import", NO_NET, VK, "recover", ...args, "--store", storeDir, "--identity", keyFile], { encoding: "utf8", env: { PATH: process.env.PATH } });
  return { dir, storeDir, owner, recovery, harvests, put, vk };
}

test("one unlock prompt covers a run of several bundles, and names the Workers", () => {
  const bundles = [
    { count: 58, worker: "app-big", scope: "c/big", env: "prod" },
    { count: 34, worker: "hub", scope: "c/hub", env: "prod" },
    { count: 3, worker: "a", scope: "c/a", env: "prod" }, { count: 1, worker: "b", scope: "c/b", env: "prod" }, { count: 2, worker: "c", scope: "c/c", env: "prod" },
  ];
  let asked = 0;
  let reason = "";
  recoverGate({ synthetic: false }, bundles, {}, (r: string) => { asked++; reason = r; return { ok: true }; });
  assert.equal(asked, 1);
  assert.equal(reason, "take in 98 secrets from 5 Workers (app-big, hub, a, b and 1 more) into the vault");
  assert.equal(unlockReason([bundles[1]]), "take in 34 secrets from the hub Worker into c/hub:prod");
  assert.throws(() => recoverGate({ synthetic: false }, bundles, { CLAUDECODE: "1" }, () => ({ ok: true })), /human_only/);
  assert.throws(() => recoverGate({ synthetic: false }, bundles, {}, () => ({ ok: false, error: "cancelled" })), /touch_id_refused/);
});

test("a folder run takes every bundle not yet taken in, one line per Worker, oldest first; a second run asks nothing", async () => {
  const t = await setup();
  try {
    const to = [t.owner, t.recovery];
    t.put("w-one", "2.json", await makeBundle(to, "w-one", "c/one", { SYNTH_A: "SYNTH_a_newest" }, "run-3", "2026-12-14T07:00:00.000Z"));
    t.put("w-one", "1.json", await makeBundle(to, "w-one", "c/one", { SYNTH_A: "SYNTH_a_older", SYNTH_B: "SYNTH_b" }, "run-1", "2026-12-14T06:00:00.000Z"));
    t.put("w-two", "1.json", await makeBundle(to, "w-two", "c/two", { SYNTH_C: "SYNTH_c" }, "run-2", "2026-12-14T06:30:00.000Z"));
    const done = { ...(await makeBundle(to, "w-old", "c/old", { SYNTH_D: "SYNTH_d" }, "run-0", "2026-12-13T00:00:00.000Z")), recovered: { at: "2026-12-13T01:00:00.000Z" } };
    t.put("w-old", "1.json", done);

    let gates = 0;
    const { take, skipped } = collectBundles([t.harvests, join(t.harvests, "w-two")]);
    assert.deepEqual(take.map((f) => f.bundle.run_id), ["run-1", "run-2", "run-3"], "oldest harvest first, a path named twice taken once");
    assert.deepEqual(skipped.map((s) => s.worker), ["w-old"]);
    const results = recoverBatch({ storeDir: t.storeDir, take, gate: () => gates++, resolveIdentity: () => t.owner });
    assert.equal(gates, 1, "one unlock for the whole run");
    assert.equal(results.length, 3);

    const one = readScopeEnv(t.storeDir, "c/one", "prod", t.owner).keys;
    assert.equal(one.SYNTH_A.value, "SYNTH_a_newest", "the newest harvest is the value the vault ends on");
    assert.deepEqual(one.SYNTH_A.prior_values.map((p: any) => p.value), ["SYNTH_a_old", "SYNTH_a_older"]);
    assert.equal(one.SYNTH_B.caller, "human");
    assert.equal(readScopeEnv(t.storeDir, "c/two", "prod", t.owner).keys.SYNTH_C.value, "SYNTH_c", "a scope with no file yet is made");
    for (const f of take) assert.ok(JSON.parse(readFileSync(f.path, "utf8")).recovered.at, "each bundle notes its recovery");

    const again = t.vk(t.harvests);
    assert.equal(again.status, 0, again.stderr);
    assert.match(again.stderr, /nothing to take in/);
    assert.equal(JSON.parse(again.stdout).bundles.length, 0);
    let asked = 0;
    assert.deepEqual(recoverBatch({ storeDir: t.storeDir, take: collectBundles([t.harvests]).take, gate: () => asked++, resolveIdentity: () => t.owner }), []);
    assert.equal(asked, 0, "nothing to take in asks no unlock");
  } finally {
    rmSync(t.dir, { recursive: true, force: true });
  }
});

test("vk recover <folder> prints one line per Worker, counts on stdout, never a value, and writes nothing to a Worker", async () => {
  const t = await setup();
  try {
    const to = [t.owner, t.recovery];
    t.put("w-one", "1.json", await makeBundle(to, "w-one", "c/one", { SYNTH_A: "SYNTH_a_worker", SYNTH_B: "SYNTH_b_worker" }, "run-1", "2026-12-14T06:00:00.000Z"));
    t.put("w-two", "1.json", await makeBundle(to, "w-two", "c/two", { SYNTH_C: "SYNTH_c_worker" }, "run-2", "2026-12-14T06:30:00.000Z"));
    const r = t.vk(t.harvests);
    assert.equal(r.status, 0, r.stderr);
    assert.match(r.stderr, /w-one -> c\/one:prod: 1 added, 1 replaced \(SYNTH_A\), 0 already equal, 0 held back/);
    assert.match(r.stderr, /w-two -> c\/two:prod: 1 added, 0 replaced, 0 already equal, 0 held back/);
    const out = JSON.parse(r.stdout);
    assert.equal(out.worker_unchanged, true);
    assert.deepEqual(out.totals, { bundles: 2, added: 2, replaced: 1, synced: 0, held_back: 0 });
    assert.deepEqual(out.bundles[0].replaced, ["SYNTH_A"]);
    for (const v of ["SYNTH_a_worker", "SYNTH_b_worker", "SYNTH_c_worker", "SYNTH_a_old"]) assert.equal((r.stdout + r.stderr).includes(v), false, "no value printed");
  } finally {
    rmSync(t.dir, { recursive: true, force: true });
  }
});

test("every refusal comes before anything is written: a named bundle already taken in, a stray file, a bundle of another vault", async () => {
  const t = await setup();
  try {
    const to = [t.owner, t.recovery];
    const good = t.put("w-one", "1.json", await makeBundle(to, "w-one", "c/one", { SYNTH_A: "SYNTH_a_worker" }, "run-1", "2026-12-14T06:00:00.000Z"));
    const scopeFile = () => JSON.stringify(readScopeEnv(t.storeDir, "c/one", "prod", t.owner));
    const scopeBefore = scopeFile();
    const unchanged = () => {
      assert.equal(scopeFile(), scopeBefore, "no scope written");
      assert.equal(JSON.parse(readFileSync(good, "utf8")).recovered, undefined, "no bundle marked");
    };

    const strangers = [generateIdentity("owner"), generateIdentity("recovery")];
    const foreign = t.put("w-x", "1.json", await makeBundle(strangers, "w-x", "c/x", { SYNTH_X: "SYNTH_x" }, "run-9", "2026-12-14T08:00:00.000Z"));
    const r1 = t.vk(t.harvests);
    assert.equal(r1.status, 1);
    assert.match(r1.stderr, /nothing was taken in/);
    unchanged();
    rmSync(foreign);

    writeFileSync(join(t.harvests, "w-one", "notes.json"), JSON.stringify({ hello: 1 }));
    const r2 = t.vk(t.harvests);
    assert.equal(r2.status, 1);
    assert.match(r2.stderr, /not_a_harvest_bundle/);
    unchanged();
    rmSync(join(t.harvests, "w-one", "notes.json"));

    const done = t.put("w-two", "1.json", { ...(await makeBundle(to, "w-two", "c/two", { SYNTH_C: "SYNTH_c" }, "run-2", "2026-12-14T06:30:00.000Z")), recovered: { at: "2026-12-14T07:00:00.000Z" } });
    const r3 = t.vk(good, done);
    assert.equal(r3.status, 1);
    assert.match(r3.stderr, /already_recovered/);
    unchanged();

    const r4 = t.vk(done, "--force");
    assert.equal(r4.status, 0, r4.stderr);
    assert.equal(JSON.parse(r4.stdout).bundles[0].worker, "w-two", "--force takes a named bundle in again");
  } finally {
    rmSync(t.dir, { recursive: true, force: true });
  }
});
