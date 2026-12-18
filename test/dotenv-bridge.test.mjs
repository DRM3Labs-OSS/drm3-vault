import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { generateIdentity } from "../lib/crypto.ts";
import { diffDotenv, importDotenv, moveDotenvKey, parseDotenv, restoreDotenvKey } from "../lib/dotenv.mjs";
import { loadKeychainIdentity, setKeychainImpl, storeKeychainIdentity } from "../lib/keychain.mjs";
import { resolveScope } from "../lib/resolve.mjs";
import { writeSchemaProjection, writeScopeMeta, writeVaultMeta } from "../lib/store.mjs";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const VK_BIN = join(REPO_ROOT, "bin", "vk.mjs");

test("parseDotenv handles export, quotes, and inline comments", () => {
  const parsed = parseDotenv(`
    # comment
    export A_KEY="SYNTH_ALPHA"
    B_KEY='SYNTH_BETA # literal'
    C_KEY=SYNTH_GAMMA # trailing comment
  `);
  assert.deepEqual(parsed, { A_KEY: "SYNTH_ALPHA", B_KEY: "SYNTH_BETA # literal", C_KEY: "SYNTH_GAMMA" });
});

test("Rung 1 shadow import + diff-dotenv (names only) + Rung 2 delete .env and run via vk run", () => {
  const dir = mkdtempSync(join(tmpdir(), "vk-bridge-"));
  const storeDir = join(dir, "store");
  const owner = generateIdentity("owner");
  const recovery = generateIdentity("recovery");
  const ownerKeyPath = join(dir, "owner.key");
  writeFileSync(ownerKeyPath, JSON.stringify(owner));

  try {
    writeVaultMeta(storeDir, {
      format: "drm3-vault-store/v1",
      synthetic: true,
      min_recipients: 2,
      envs: ["local"],
      recipients: [
        { id: owner.id, label: "Owner", role: "owner", pub: owner.pub, rules: [{ prefix: "*", envs: ["*"] }] },
        { id: recovery.id, label: "Recovery", role: "recovery", pub: recovery.pub, rules: [{ prefix: "*", envs: ["*"] }] },
      ],
    });
    writeScopeMeta(storeDir, "commons/ingest/feeds", "Feed ingest canary");
    writeSchemaProjection(storeDir, owner);

    const dotenvPath = join(dir, "canary.env");
    const canarySecret = "SYNTH_CENSUS_CANARY_999";
    writeFileSync(dotenvPath, `CENSUS_API_KEY=${canarySecret}\n`);

    const imp = importDotenv({
      storeDir,
      scope: "commons/ingest/feeds",
      env: "local",
      dotenvPath,
      identity: owner,
      defaultCaller: "agent-ok",
      defaultTier: "read",
    });
    assert.deepEqual(imp.keys, ["CENSUS_API_KEY"]);
    assert.ok(!JSON.stringify(imp).includes(canarySecret));

    const diffMatch = diffDotenv({ storeDir, scope: "commons/ingest/feeds", env: "local", dotenvPath, identity: owner });
    assert.equal(diffMatch.ok, true);
    assert.deepEqual(diffMatch.matching, ["CENSUS_API_KEY"]);

    writeFileSync(dotenvPath, "CENSUS_API_KEY=SYNTH_CHANGED\nEXTRA_KEY=SYNTH_EXTRA\n");
    const diffDrift = diffDotenv({ storeDir, scope: "commons/ingest/feeds", env: "local", dotenvPath, identity: owner });
    assert.equal(diffDrift.ok, false);
    assert.deepEqual(diffDrift.mismatchedValue, ["CENSUS_API_KEY"]);
    assert.deepEqual(diffDrift.onlyInDotenv, ["EXTRA_KEY"]);
    assert.ok(!JSON.stringify(diffDrift).includes("SYNTH_CHANGED"));

    rmSync(dotenvPath);
    const runRes = spawnSync(
      process.execPath,
      [
        VK_BIN, "run", "commons/ingest/feeds:local",
        "--keys", "CENSUS_API_KEY",
        "--store", storeDir,
        "--identity", ownerKeyPath,
        "--",
        process.execPath, "-e", "if (process.env.CENSUS_API_KEY !== 'SYNTH_CENSUS_CANARY_999') process.exit(2);",
      ],
      { env: { PATH: process.env.PATH, VK_CALLER: "agent", VK_USES_LOG: join(dir, "uses.jsonl") }, encoding: "utf8" },
    );
    assert.equal(runRes.status, 0, runRes.stderr);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("moveDotenvKey + restoreDotenvKey swaps single key cleanly and preserves neighbors", () => {
  const dir = mkdtempSync(join(tmpdir(), "vk-move-"));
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
    writeSchemaProjection(storeDir, owner);

    const dotenvPath = join(dir, ".env");
    writeFileSync(dotenvPath, "# header comment\nNEIGHBOR_A=SYNTH_KEEP_A\nTARGET_KEY=SYNTH_MOVE_ME\nNEIGHBOR_B=SYNTH_KEEP_B\n");

    const moved = moveDotenvKey({
      storeDir,
      scope: "commons",
      env: "prod",
      dotenvPath,
      key: "TARGET_KEY",
      identity: owner,
      meta: { caller: "agent-ok", tier: "deploy", desc: "Moved canary" },
    });
    assert.equal(moved.ok, true);
    assert.equal(moved.key, "TARGET_KEY");
    assert.equal(moved.scope, "commons");
    assert.equal(moved.env, "prod");
    assert.equal(moved.fingerprint.length, 16);
    assert.ok(!JSON.stringify(moved).includes("SYNTH_MOVE_ME"));

    const afterMove = readFileSync(dotenvPath, "utf8");
    assert.ok(!afterMove.includes("SYNTH_MOVE_ME"));
    assert.match(afterMove, /# TARGET_KEY moved to drm3-vault \(commons:prod\)/);
    assert.ok(afterMove.includes("NEIGHBOR_A=SYNTH_KEEP_A"));
    assert.ok(afterMove.includes("NEIGHBOR_B=SYNTH_KEEP_B"));

    const resolved = resolveScope({ storeDir, scope: "commons", env: "prod", identity: owner, caller: "agent" });
    assert.equal(resolved.keys.find((k) => k.name === "TARGET_KEY")?.value, "SYNTH_MOVE_ME");

    const restored = restoreDotenvKey({ storeDir, scope: "commons", env: "prod", dotenvPath, key: "TARGET_KEY", identity: owner });
    assert.equal(restored.ok, true);
    const afterRestore = readFileSync(dotenvPath, "utf8");
    assert.ok(afterRestore.includes("TARGET_KEY=SYNTH_MOVE_ME"));
    assert.ok(afterRestore.includes("NEIGHBOR_A=SYNTH_KEEP_A"));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("keychain helper supports mock store/load round-trip", () => {
  const mem = new Map();
  setKeychainImpl({
    store: (svc, role, obj) => mem.set(`${svc}/${role}`, obj),
    load: (svc, role) => {
      const v = mem.get(`${svc}/${role}`);
      if (!v) throw new Error(`keychain_not_found: ${svc}/${role}`);
      return v;
    },
  });
  try {
    const id = generateIdentity("owner");
    storeKeychainIdentity("drm3-vault/test", "owner", id);
    assert.deepEqual(loadKeychainIdentity("drm3-vault/test", "owner"), id);
    assert.throws(() => loadKeychainIdentity("drm3-vault/test", "missing"), /keychain_not_found/);
  } finally {
    setKeychainImpl(null);
  }
});
