// vk harvest-cf against a mocked Cloudflare API whose Worker runs the uploaded modules themselves, sealed to a
// synthetic vault; the bundle holds ciphertext only and the deployment ends as it began.
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import test from "node:test";
import { decryptEnvelope, generateIdentity } from "../lib/crypto.ts";
import { harvestEnv, TOKEN_HEADER } from "../lib/harvest-core.ts";
import { harvestWorker } from "../lib/harvest.ts";
import { writeVaultMeta } from "../lib/store.ts";

const SECRETS = { SYNTH_ALPHA: "SYNTH_alpha_value_1", SYNTH_BETA: "SYNTH_beta_value_2" };

function setup() {
  const dir = mkdtempSync(join(tmpdir(), "vk-harvest-"));
  const owner = generateIdentity("owner");
  const recovery = generateIdentity("recovery");
  const storeDir = join(dir, "store");
  writeVaultMeta(storeDir, {
    format: "drm3-vault-store/v1", synthetic: true, min_recipients: 2, envs: ["prod"],
    recipients: [owner, recovery].map((r) => ({ id: r.id, role: r.id, pub: r.pub, rules: [{ prefix: "*", envs: ["*"] }] })),
  });
  return { dir, owner, recovery, storeDir };
}

/** A mocked account: the API, and a Worker that runs whatever version the request is routed to. */
function mockCloudflare(dir: string, opts: { split?: boolean; keptSecrets?: string[]; answer?: boolean; lag?: number; flap?: boolean; handlers?: string[] } = {}) {
  const calls: { method: string; path: string; body?: any }[] = [];
  let deployment: any = { id: "dep_0", versions: opts.split ? [{ version_id: "ver_base", percentage: 50 }, { version_id: "ver_x", percentage: 50 }] : [{ version_id: "ver_base", percentage: 100 }] };
  let worker: any = null;
  let n = 0;
  let previous: any = null;
  let lag = 0;
  const ok = (result: unknown) => new Response(JSON.stringify({ success: true, result }), { status: 200 });
  const secretBindings = (names: string[]) => names.map((name) => ({ type: "secret_text", name }));
  const fetchImpl = async (url: string, init: any = {}) => {
    const method = init.method || "GET";
    if (url.startsWith("https://w.example.test/")) {
      const override = new Headers(init.headers).get("Cloudflare-Workers-Version-Overrides");
      const routed = override && deployment.versions.some((v: any) => v.version_id === "ver_h") && override === `w="ver_h"`;
      if (!routed || opts.answer === false) return new Response(JSON.stringify({ status: "ok" }), { headers: { "content-type": "application/json" } });
      return worker.fetch(new Request(url, { headers: init.headers }), { ...SECRETS, VK_HARVEST_VERSION: { id: "ver_h" } });
    }
    const path = url.replace(/^https:\/\/api\.cloudflare\.com\/client\/v4\/accounts\/acct/, "");
    calls.push({ method, path, body: typeof init.body === "string" ? JSON.parse(init.body) : undefined });
    if (path === "/workers/scripts/w/deployments" && method === "GET") {
      if (lag > 0) return (lag--, ok({ deployments: [previous] })); // a lagging replica: the deployment before the last write
      if (opts.flap && n++ % 2) return ok({ deployments: [{ id: "dep_old", versions: [{ version_id: "ver_old", percentage: 100 }] }] });
      return ok({ deployments: [deployment] });
    }
    if (path === "/workers/scripts/w/deployments" && method === "POST") {
      previous = deployment;
      lag = opts.lag || 0;
      deployment = { id: `dep_${++n}`, versions: JSON.parse(init.body).versions };
      return ok({ id: deployment.id });
    }
    if (path === "/workers/scripts/w/versions?per_page=1") return ok({ items: [{ id: "ver_base" }] });
    if (path === "/workers/scripts/w/secrets") return ok(Object.keys(SECRETS).map((name) => ({ name, type: "secret_text" })));
    if (path === "/workers/scripts/w/versions/ver_base") {
      return ok({ resources: { bindings: secretBindings(Object.keys(SECRETS)), script: { handlers: opts.handlers || ["fetch"], named_handlers: [{ name: "ProbeDO", handlers: ["class"] }] } } });
    }
    if (path.startsWith("/workers/durable_objects/namespaces")) return ok([{ script: "w", class: "ProbeDO" }, { script: "other", class: "Elsewhere" }]);
    if (path.startsWith("/workers/domains")) return ok([{ hostname: "w.example.test", service: "w", environment: "production" }]);
    if (path === "/workers/scripts/w/versions?bindings_inherit=strict" && method === "POST") {
      const form: FormData = init.body;
      const meta = JSON.parse(String(form.get("metadata")));
      assert.deepEqual(meta.keep_bindings, ["secret_text", "secret_key"]);
      const vdir = mkdtempSync(join(dir, "upload-")); // a fresh folder per upload: the ESM cache never serves an older run
      writeFileSync(join(vdir, "harvest-core.mjs"), await (form.get("harvest-core.mjs") as File).text());
      writeFileSync(join(vdir, "harvest.mjs"), await (form.get("harvest.mjs") as File).text());
      writeFileSync(join(dir, "harvest.mjs"), await (form.get("harvest.mjs") as File).text());
      worker = (await import(pathToFileURL(join(vdir, "harvest.mjs")).href)).default;
      calls[calls.length - 1].body = meta;
      return ok({ id: "ver_h" });
    }
    if (path === "/workers/scripts/w/versions/ver_h") return ok({ resources: { bindings: [...secretBindings(opts.keptSecrets || Object.keys(SECRETS)), { type: "version_metadata", name: "VK_HARVEST_VERSION" }] } });
    return new Response(JSON.stringify({ success: false, errors: [{ code: 404 }] }), { status: 404 });
  };
  return { fetchImpl: fetchImpl as unknown as typeof fetch, calls, deployment: () => deployment, worker: () => worker };
}

const run = (storeDir: string, fetchImpl: typeof fetch, extra = {}) =>
  harvestWorker({ storeDir, worker: "w", scope: "s/app", env: "prod", accountId: "acct", apiToken: "SYNTH_TOKEN", fetchImpl, pollMs: 1, pollTries: 3, settle: { reads: 2, gapMs: 0, windows: 3 }, ...extra });

test("harvest-cf seals the Worker's secrets to the vault, keeps ciphertext only, and gives the deployment back", async () => {
  const { dir, owner, recovery, storeDir } = setup();
  try {
    const cf = mockCloudflare(dir);
    const res: any = await run(storeDir, cf.fetchImpl);
    assert.equal(res.count, 2);
    assert.deepEqual(res.names.sort(), Object.keys(SECRETS).sort());
    assert.equal(res.harvest_version_id, "ver_h");
    assert.equal(res.deployment.restored, true);
    const deploys = cf.calls.filter((c) => c.method === "POST" && c.path.endsWith("/deployments")).map((c) => c.body.versions);
    assert.deepEqual(deploys, [
      [{ version_id: "ver_base", percentage: 100 }, { version_id: "ver_h", percentage: 0 }],
      [{ version_id: "ver_base", percentage: 100 }],
    ]);
    assert.deepEqual(cf.deployment().versions, [{ version_id: "ver_base", percentage: 100 }]);
    const upload = cf.calls.find((c) => c.path.includes("bindings_inherit"));
    assert.deepEqual(upload?.body.bindings, [{ type: "version_metadata", name: "VK_HARVEST_VERSION" }]);
    assert.match(readFileSync(join(dir, "harvest.mjs"), "utf8"), /export class ProbeDO /);
    assert.doesNotMatch(readFileSync(join(dir, "harvest.mjs"), "utf8"), /Elsewhere/);

    const raw = readFileSync(res.bundlePath, "utf8");
    for (const v of Object.values(SECRETS)) assert.equal(raw.includes(v), false, "the bundle must hold no plaintext value");
    if (process.platform !== "win32") assert.equal(statSync(res.bundlePath).mode & 0o777, 0o600);
    const bundle = JSON.parse(raw);
    for (const who of [owner, recovery]) {
      const payload = decryptEnvelope(bundle.envelope, who, "s/app", harvestEnv("prod", "w"));
      assert.deepEqual(payload.secrets, SECRETS);
      assert.equal(payload.run_id, bundle.run_id);
      assert.equal(payload.version_id, "ver_h");
    }
    assert.throws(() => decryptEnvelope(bundle.envelope, owner, "s/app", "prod"), /envelope_scope_mismatch/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("the harvest Worker answers 404 without the run's token and after its deadline", async () => {
  const { dir, storeDir } = setup();
  try {
    const cf = mockCloudflare(dir);
    await run(storeDir, cf.fetchImpl);
    const w = cf.worker();
    const env = { ...SECRETS, VK_HARVEST_VERSION: { id: "ver_h" } };
    assert.equal((await w.fetch(new Request("https://w.example.test/health"), env)).status, 404);
    const wrong = await w.fetch(new Request("https://w.example.test/health", { headers: { [TOKEN_HEADER]: "not-the-token" } }), env);
    assert.equal(wrong.status, 404);
    assert.equal(await wrong.text(), "");
    // A run whose deadline has passed (its clock 20 minutes behind): the version answers nothing, and goes back to 0.
    const late = mockCloudflare(dir);
    await assert.rejects(run(storeDir, late.fetchImpl, { now: () => Date.now() - 20 * 60_000 }), /harvest_no_answer/);
    assert.deepEqual(late.deployment().versions, [{ version_id: "ver_base", percentage: 100 }]);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("harvest-cf refuses a Worker in a gradual deployment before uploading anything", async () => {
  const { dir, storeDir } = setup();
  try {
    const cf = mockCloudflare(dir, { split: true });
    await assert.rejects(run(storeDir, cf.fetchImpl), /deployment_split/);
    assert.equal(cf.calls.some((c) => c.method === "POST"), false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("harvest-cf deploys nothing when the uploaded version did not keep the Worker's secrets", async () => {
  const { dir, storeDir } = setup();
  try {
    const cf = mockCloudflare(dir, { keptSecrets: ["SYNTH_ALPHA"] });
    await assert.rejects(run(storeDir, cf.fetchImpl), /harvest_version_secrets_differ/);
    assert.equal(cf.calls.some((c) => c.method === "POST" && c.path.endsWith("/deployments")), false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("harvest-cf gives the deployment back even when the harvest version never answers", async () => {
  const { dir, storeDir } = setup();
  try {
    const cf = mockCloudflare(dir, { answer: false });
    await assert.rejects(run(storeDir, cf.fetchImpl), /harvest_no_answer/);
    assert.deepEqual(cf.deployment().versions, [{ version_id: "ver_base", percentage: 100 }]);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("harvest-cf reads a lagging deployment list again and still gives the deployment back", async () => {
  const { dir, storeDir } = setup();
  try {
    const cf = mockCloudflare(dir, { lag: 3 });
    const res: any = await run(storeDir, cf.fetchImpl);
    assert.equal(res.deployment.restored, true);
    assert.deepEqual(cf.deployment().versions, [{ version_id: "ver_base", percentage: 100 }]);
    assert.equal(cf.calls.filter((c) => c.method === "POST" && c.path.endsWith("/deployments")).length, 2);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("harvest-cf deploys nothing while the deployment reads disagree (it never splits from an older version)", async () => {
  const { dir, storeDir } = setup();
  try {
    const cf = mockCloudflare(dir, { flap: true });
    await assert.rejects(run(storeDir, cf.fetchImpl), /api_reads_unsettled/);
    assert.equal(cf.calls.some((c) => c.method === "POST"), false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("the harvest version carries a stub of each handler the Worker exports and of each plain method on its default export, and refuses an event or a name it has none for", async () => {
  const { dir, storeDir } = setup();
  try {
    const cf = mockCloudflare(dir, { handlers: ["fetch", "queue", "scheduled"] });
    const res: any = await run(storeDir, cf.fetchImpl);
    assert.equal(res.count, 2);
    const w = cf.worker();
    let retried = 0;
    await w.queue({ retryAll: () => retried++ });
    assert.equal(retried, 1, "a queue batch that reached the harvest version goes back to its queue unacknowledged");
    assert.equal(typeof w.scheduled, "function");
    assert.equal(w.email, undefined, "no stub for a handler the Worker does not export");

    // Cloudflare lists every function on the default export: a Worker's own `handle` method (seen 2026-12-14).
    const method = mockCloudflare(dir, { handlers: ["fetch", "handle"] });
    const m: any = await run(storeDir, method.fetchImpl);
    assert.equal(m.count, 2);
    assert.equal(m.deployment.restored, true);
    assert.throws(() => method.worker().handle(), /not served by the harvest version/, "a plain method's stub throws if anything calls it");

    // An event Cloudflare dispatches that has no stub refuses before any upload.
    const odd = mockCloudflare(dir, { handlers: ["fetch", "trace"] });
    await assert.rejects(run(storeDir, odd.fetchImpl), /unexpected_handler: w exports a trace handler/);
    assert.equal(odd.calls.some((c) => c.method !== "GET"), false, "nothing uploaded or deployed");

    for (const bad of ["__proto__", "a-b", "x(){}; evil", "1st"]) {
      const b = mockCloudflare(dir, { handlers: ["fetch", bad] });
      await assert.rejects(run(storeDir, b.fetchImpl), /unexpected_handler/, `${bad} is refused`);
      assert.equal(b.calls.some((c) => c.method !== "GET"), false, "nothing uploaded or deployed");
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
