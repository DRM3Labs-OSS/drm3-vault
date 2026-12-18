import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { pushCloudflareWorkerSecrets } from "../lib/cloudflare.ts";
import { generateIdentity } from "../lib/crypto.ts";
import { inspectKey, rotateKeyValue } from "../lib/dossier.mjs";
import { normalizeKeyEntry, writeSchemaProjection, writeScopeEnv, writeScopeMeta, writeVaultMeta } from "../lib/store.mjs";

test("pushCloudflareWorkerSecrets pushes intersection, strips prefix, bounces Worker, and tracks rotation drift", async () => {
  const dir = mkdtempSync(join(tmpdir(), "vk-cf-push-"));
  const storeDir = join(dir, "store");
  const owner = generateIdentity("owner");
  const recovery = generateIdentity("recovery");

  try {
    writeVaultMeta(storeDir, {
      format: "drm3-vault-store/v1",
      synthetic: true,
      min_recipients: 2,
      envs: ["prod"],
      recipients: [
        { id: owner.id, label: "Owner", role: "owner", pub: owner.pub, rules: [{ prefix: "*", envs: ["*"] }] },
        { id: recovery.id, label: "Recovery", role: "recovery", pub: recovery.pub, rules: [{ prefix: "*", envs: ["*"] }] },
      ],
    });
    writeScopeMeta(storeDir, "commons", "Root");
    writeScopeEnv(storeDir, "commons", "prod", {
      scope_note: "",
      keys: {
        CLOUDFLARE_ACCOUNT_ID: normalizeKeyEntry({ value: "acct_synth_123", caller: "agent-ok", tier: "read" }),
        CLOUDFLARE_API_TOKEN: normalizeKeyEntry({ value: "SYNTH_CF_TOK", caller: "agent-ok", tier: "deploy" }),
        SYNTH_OPS_READ: normalizeKeyEntry({ value: "SYNTH_OPS_READ_VALUE", caller: "agent-ok", tier: "read" }),
      },
    });
    writeScopeMeta(storeDir, "commons/monitor", "Monitor");
    writeScopeEnv(storeDir, "commons/monitor", "prod", {
      scope_note: "",
      keys: {
        MON_ADMIN_KEY: normalizeKeyEntry({ value: "SYNTH_ADMIN_1", caller: "agent-ok", tier: "write" }),
        LOCAL_ONLY_KEY: normalizeKeyEntry({ value: "SYNTH_SKIP_ME", caller: "agent-ok", tier: "read" }),
      },
    });
    writeSchemaProjection(storeDir, owner);

    let depId = "dep_before_1";
    const uploaded = [];
    const mockFetch = async (url: string, init: any = {}) => {
      if (url.endsWith("/versions?per_page=1")) {
        return new Response(JSON.stringify({ success: true, result: { items: [{ id: "ver_1" }] } }), { status: 200 });
      }
      if (url.endsWith("/deployments") && (!init.method || init.method === "GET")) {
        return new Response(JSON.stringify({ success: true, result: { deployments: [{ id: depId, versions: [{ version_id: "ver_1", percentage: 100 }] }] } }), { status: 200 });
      }
      if (url.endsWith("/deployments") && init.method === "POST") {
        depId = "dep_after_2";
        return new Response(JSON.stringify({ success: true, result: { id: depId } }), { status: 200 });
      }
      if (url.endsWith("/secrets") && (!init.method || init.method === "GET")) {
        return new Response(JSON.stringify({ success: true, result: [{ name: "ADMIN_KEY" }, { name: "SYNTH_OPS_READ" }] }), { status: 200 });
      }
      if (url.endsWith("/secrets") && init.method === "PUT") {
        depId = "dep_after_2"; // each secret write makes a new version and deploys it
        const body = JSON.parse(init.body);
        uploaded.push(body);
        return new Response(JSON.stringify({ success: true, result: { name: body.name } }), { status: 200 });
      }
      if (url === "https://status.example.test/health") {
        return new Response(JSON.stringify({ status: "ok", version: "0.81.0" }), { status: 200 });
      }
      return new Response("not found", { status: 404 });
    };

    const res = await pushCloudflareWorkerSecrets({
      storeDir,
      scope: "commons/monitor",
      env: "prod",
      worker: "drm3-global-monitor",
      identity: owner,
      stripPrefix: "MON_",
      healthUrl: "https://status.example.test/health",
      fetchImpl: mockFetch,
    });

    assert.equal(res.ok, true);
    assert.equal(res.bounced, true);
    assert.equal(res.beforeDeploymentId, "dep_before_1");
    assert.equal(res.afterDeploymentId, "dep_after_2");
    assert.equal(res.pushedCount, 2);
    assert.deepEqual(uploaded.map((u) => u.name).sort(), ["ADMIN_KEY", "SYNTH_OPS_READ"]);
    assert.equal(uploaded.some((u) => u.name === "CLOUDFLARE_API_TOKEN" || u.name === "CLOUDFLARE_ACCOUNT_ID"), false);
    assert.deepEqual(res.skippedNotOnWorker.map((s) => s.targetName), ["LOCAL_ONLY_KEY"]);
    assert.equal(res.health.version, "0.81.0");

    const beforeRotate = inspectKey({ storeDir, key: "MON_ADMIN_KEY", env: "prod", identity: owner })[0];
    assert.equal(beforeRotate.sync[0].status, "synced");

    rotateKeyValue({ storeDir, scope: "commons/monitor", env: "prod", key: "MON_ADMIN_KEY", newValue: "SYNTH_ADMIN_2", identity: owner });
    const afterRotate = inspectKey({ storeDir, key: "MON_ADMIN_KEY", env: "prod", identity: owner })[0];
    assert.equal(afterRotate.sync[0].status, "drifted");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
