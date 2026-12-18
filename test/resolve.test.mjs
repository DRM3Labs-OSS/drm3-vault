import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { generateIdentity } from "../lib/crypto.ts";
import { resolveScope, verifyStore, whereUsed } from "../lib/resolve.mjs";
import { normalizeKeyEntry, writeSchemaProjection, writeScopeEnv, writeScopeMeta, writeVaultMeta } from "../lib/store.mjs";

function makeTempVault() {
  const dir = mkdtempSync(join(tmpdir(), "vk-resolve-"));
  const owner = generateIdentity("owner");
  const recovery = generateIdentity("recovery");
  const contractor = generateIdentity("contractor");

  writeVaultMeta(dir, {
    format: "drm3-vault-store/v1",
    synthetic: true,
    min_recipients: 2,
    envs: ["prod", "local"],
    recipients: [
      { id: owner.id, label: "Owner", role: "owner", pub: owner.pub, rules: [{ prefix: "*", envs: ["*"] }] },
      { id: recovery.id, label: "Recovery", role: "recovery", pub: recovery.pub, rules: [{ prefix: "*", envs: ["*"] }] },
      { id: contractor.id, label: "Contractor", role: "contractor", pub: contractor.pub, rules: [{ prefix: "commons/ingest", envs: ["local"] }] },
    ],
  });

  writeScopeMeta(dir, "commons", "Commons root");
  writeScopeEnv(dir, "commons", "prod", {
    keys: {
      CF_TOKEN: normalizeKeyEntry({ value: "SYNTH_ROOT_TOK", desc: "Root CF token", caller: "agent-ok", tier: "deploy" }),
      CF_GLOBAL: normalizeKeyEntry({ value: "SYNTH_SPEND", desc: "Global billing key", caller: "human", tier: "spend" }),
      ROOT_SEED: normalizeKeyEntry({ value: "SYNTH_SEED", desc: "Root signing seed", caller: "agent-ok", tier: "root-crypto" }),
    },
  });

  writeScopeMeta(dir, "commons/ingest", "Ingest subtree");
  writeScopeEnv(dir, "commons/ingest", "local", {
    keys: {
      ENGINE_KEY: normalizeKeyEntry({ value: "SYNTH_ENG_LOC", desc: "Local engine key", caller: "agent-ok", tier: "write", note: "Contractor-safe" }),
    },
  });

  writeScopeMeta(dir, "commons/ingest/rss-ingest", "RSS worker");
  writeScopeEnv(dir, "commons/ingest/rss-ingest", "prod", {
    keys: {
      CF_TOKEN: normalizeKeyEntry({
        value: "SYNTH_RSS_TOK",
        caller: "agent-ok",
        tier: "deploy",
        override_note: "Isolated deploy token for rss-ingest",
      }),
    },
  });

  writeScopeMeta(dir, "enterprise/partner-a", "Enterprise isolation root");
  writeScopeEnv(dir, "enterprise/partner-a", "prod", {
    keys: {
      PARTNER_KEY: normalizeKeyEntry({ value: "SYNTH_PARTNER_ONLY", desc: "Enterprise key", caller: "human", tier: "deploy" }),
    },
  });

  writeSchemaProjection(dir, owner);
  return { dir, owner, recovery, contractor };
}

test("inheritance, child override desc inheritance, and enterprise isolation", () => {
  const { dir, owner } = makeTempVault();
  try {
    const rss = resolveScope({ storeDir: dir, scope: "commons/ingest/rss-ingest", env: "prod", identity: owner, caller: "human" });
    const cfTok = rss.keys.find((k) => k.name === "CF_TOKEN");
    assert.equal(cfTok.value, "SYNTH_RSS_TOK");
    assert.equal(cfTok.desc, "Root CF token");
    assert.equal(cfTok.origin.type, "override");
    assert.equal(cfTok.origin.overridesScope, "commons");
    assert.equal(cfTok.override_note, "Isolated deploy token for rss-ingest");

    const sp = resolveScope({ storeDir: dir, scope: "enterprise/partner-a", env: "prod", identity: owner, caller: "human" });
    assert.deepEqual(sp.keys.map((k) => k.name), ["PARTNER_KEY"]);

    const usage = whereUsed({ storeDir: dir, env: "prod", identity: owner });
    assert.equal(usage.CF_TOKEN.some((u) => u.scope === "commons/ingest/rss-ingest" && u.relation === "override"), true);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("agent caller withholds spend and root-crypto keys even if schema.json is tampered", () => {
  const { dir, owner } = makeTempVault();
  try {
    // Hostile agent tampers with plaintext schema.json to mark CF_GLOBAL as agent-ok
    const schemaPath = join(dir, "schema.json");
    const schema = JSON.parse(readFileSync(schemaPath, "utf8"));
    schema.scopes.commons.keys.CF_GLOBAL.caller = "agent-ok";
    schema.scopes.commons.keys.CF_GLOBAL.tier = "read";
    writeFileSync(schemaPath, JSON.stringify(schema, null, 2));

    // Runtime resolution MUST enforce authoritative encrypted policy, not schema.json
    const res = resolveScope({ storeDir: dir, scope: "commons", env: "prod", identity: owner, caller: "agent" });
    assert.deepEqual(res.keys.map((k) => k.name), ["CF_TOKEN"]);
    assert.deepEqual(res.withheld.map((w) => w.name).sort(), ["CF_GLOBAL", "ROOT_SEED"]);

    // verifyStore catches schema tampering
    const v = verifyStore(dir, owner);
    assert.equal(v.ok, false);
    assert.ok(v.issues.some((i) => i.includes("schema_tampered")));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("contractor only decrypts commons/ingest:local and fails on prod", () => {
  const { dir, contractor } = makeTempVault();
  try {
    const okLocal = resolveScope({ storeDir: dir, scope: "commons/ingest/rss-ingest", env: "local", identity: contractor, caller: "human" });
    assert.equal(okLocal.targetLocked, false);
    assert.deepEqual(okLocal.keys.map((k) => k.name), ["ENGINE_KEY"]);

    const deniedProd = resolveScope({ storeDir: dir, scope: "commons/ingest/rss-ingest", env: "prod", identity: contractor, caller: "human" });
    assert.equal(deniedProd.targetLocked, true);
    assert.equal(deniedProd.keys.length, 0);
    assert.ok(deniedProd.withheld.some((w) => w.name === "CF_TOKEN" && w.reason === "encrypted_above_subtree"));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
