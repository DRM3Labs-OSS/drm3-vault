import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { generateIdentity } from "../lib/crypto.ts";
import { parseDotenv } from "../lib/dotenv.ts";
import { exportDotenv, retireDotenv } from "../lib/dotenv-retire.ts";
import { resolveScope } from "../lib/resolve.ts";
import { envFilePath, listScopes, normalizeKeyEntry, writeSchemaProjection, writeScopeEnv, writeScopeMeta, writeVaultMeta } from "../lib/store.ts";
import { unsetKey } from "../lib/dossier.ts";

function makeSyntheticStore(dir) {
  const storeDir = join(dir, "store");
  const owner = generateIdentity("owner");
  const recovery = generateIdentity("recovery");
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
      SHARED_PARENT_KEY: normalizeKeyEntry({ value: "SYNTH_PARENT_001", caller: "agent-ok", tier: "read" }),
    },
  });
  writeScopeMeta(storeDir, "commons/support", "Support desk");
  writeSchemaProjection(storeDir, owner);
  return { storeDir, owner };
}

test("retireDotenv imports all keys, verifies round-trip, unlinks .env, and exportDotenv restores cleanly", () => {
  const dir = mkdtempSync(join(tmpdir(), "vk-retire-"));
  try {
    const { storeDir, owner } = makeSyntheticStore(dir);
    const dotenvPath = join(dir, ".env");
    writeFileSync(
      dotenvPath,
      [
        "# support env",
        "PUBLIC_ID=SYNTH_PUB_123",
        'EMAIL_LIST="a@example.com, b@example.com"',
        "export API_TOKEN=SYNTH_TOK_456 # trailing comment",
        "SSO_SECRET=SYNTH_SSO_789",
      ].join("\n") + "\n",
    );

    const retired = retireDotenv({
      storeDir,
      scope: "commons/support",
      env: "prod",
      dotenvPath,
      identity: owner,
      owner: "DRM3 Support",
      issuer: "Unit test",
      defaultCaller: "agent-ok",
      keyMeta: { SSO_SECRET: { caller: "human", tier: "root-crypto", desc: "SSO signing secret" } },
    });

    assert.equal(retired.ok, true);
    assert.equal(retired.count, 4);
    assert.equal(existsSync(dotenvPath), false);
    assert.ok(!JSON.stringify(retired).includes("SYNTH_"));

    const humanView = resolveScope({ storeDir, scope: "commons/support", env: "prod", identity: owner, caller: "human" });
    assert.equal(humanView.keys.find((k) => k.name === "SHARED_PARENT_KEY")?.value, "SYNTH_PARENT_001");
    assert.equal(humanView.keys.find((k) => k.name === "SSO_SECRET")?.value, "SYNTH_SSO_789");
    assert.equal(humanView.keys.find((k) => k.name === "EMAIL_LIST")?.value, "a@example.com, b@example.com");

    const agentView = resolveScope({ storeDir, scope: "commons/support", env: "prod", identity: owner, caller: "agent" });
    assert.equal(agentView.keys.some((k) => k.name === "SSO_SECRET"), false);
    assert.equal(agentView.withheld.find((w) => w.name === "SSO_SECRET")?.reason, "human_only");
    assert.equal(agentView.keys.find((k) => k.name === "API_TOKEN")?.value, "SYNTH_TOK_456");

    const exported = exportDotenv({ storeDir, scope: "commons/support", env: "prod", dotenvPath, identity: owner });
    assert.equal(exported.ok, true);
    assert.equal(exported.count, 4);
    assert.equal(existsSync(dotenvPath), true);
    if (process.platform !== "win32") assert.equal(statSync(dotenvPath).mode & 0o777, 0o600);
    assert.deepEqual(parseDotenv(readFileSync(dotenvPath, "utf8")), {
      API_TOKEN: "SYNTH_TOK_456",
      EMAIL_LIST: "a@example.com, b@example.com",
      PUBLIC_ID: "SYNTH_PUB_123",
      SSO_SECRET: "SYNTH_SSO_789",
    });

    assert.throws(
      () => exportDotenv({ storeDir, scope: "commons/support", env: "prod", dotenvPath, identity: owner }),
      /dotenv_already_exists/,
    );
    const withInherited = exportDotenv({
      storeDir,
      scope: "commons/support",
      env: "prod",
      dotenvPath,
      identity: owner,
      includeInherited: true,
      overwrite: true,
    });
    assert.equal(withInherited.count, 5);
    assert.equal(parseDotenv(readFileSync(dotenvPath, "utf8")).SHARED_PARENT_KEY, "SYNTH_PARENT_001");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("retireDotenv --allow-drained unlinks marker-only stub only after verifying markers exist in vault", () => {
  const dir = mkdtempSync(join(tmpdir(), "vk-drained-"));
  try {
    const { storeDir, owner } = makeSyntheticStore(dir);
    const stubPath = join(dir, "ops-read.env");
    writeFileSync(stubPath, "# SYNTH_OPS_READ moved to drm3-vault (commons/ops:prod) on 2026-12-09\n");

    assert.throws(
      () => retireDotenv({ storeDir, scope: "commons/ops", env: "prod", dotenvPath: stubPath, identity: owner }),
      /dotenv_has_no_keys/,
    );
    assert.throws(
      () =>
        retireDotenv({
          storeDir,
          scope: "commons/ops",
          env: "prod",
          dotenvPath: stubPath,
          identity: owner,
          allowDrained: true,
        }),
      /retire_drained_unverified: SYNTH_OPS_READ/,
    );
    assert.equal(existsSync(stubPath), true);

    writeScopeEnv(storeDir, "commons/ops", "prod", {
      scope_note: "",
      keys: {
        SYNTH_OPS_READ: normalizeKeyEntry({ value: "SYNTH_OPS_READ_001", caller: "agent-ok", tier: "read" }),
      },
    });
    const res = retireDotenv({
      storeDir,
      scope: "commons/ops",
      env: "prod",
      dotenvPath: stubPath,
      identity: owner,
      allowDrained: true,
    });
    assert.equal(res.ok, true);
    assert.equal(res.drainedStubRemoved, true);
    assert.deepEqual(res.verifiedMarkers, ["SYNTH_OPS_READ"]);
    assert.equal(existsSync(stubPath), false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("retireDotenv deduplicates identical ancestor keys, creates intermediate scope.json, and unsetKey enforces fallback", () => {
  const dir = mkdtempSync(join(tmpdir(), "vk-dedupe-"));
  try {
    const { storeDir, owner } = makeSyntheticStore(dir);
    const pureEnv = join(dir, "pure.env");
    writeFileSync(pureEnv, "SHARED_PARENT_KEY=SYNTH_PARENT_001\n");

    const pureRes = retireDotenv({
      storeDir,
      scope: "commons/sites/interest",
      env: "prod",
      dotenvPath: pureEnv,
      identity: owner,
    });
    assert.equal(pureRes.storedCount, 0);
    assert.equal(pureRes.dedupedInherited.length, 1);
    assert.equal(existsSync(pureEnv), false);
    assert.equal(existsSync(envFilePath(storeDir, "commons/sites/interest", "prod")), false);
    assert.ok(listScopes(storeDir).includes("commons/sites"));
    assert.ok(listScopes(storeDir).includes("commons/sites/interest"));

    const childResolved = resolveScope({ storeDir, scope: "commons/sites/interest", env: "prod", identity: owner, caller: "human" });
    assert.equal(childResolved.keys.find((k) => k.name === "SHARED_PARENT_KEY")?.value, "SYNTH_PARENT_001");

    const dupEnv = join(dir, "dup.env");
    writeFileSync(dupEnv, "SHARED_PARENT_KEY=SYNTH_PARENT_001\nLOCAL_ONLY=SYNTH_LOCAL\n");
    const noDedupe = retireDotenv({
      storeDir,
      scope: "commons/sites/custom",
      env: "prod",
      dotenvPath: dupEnv,
      identity: owner,
      dedupeInherited: false,
    });
    assert.equal(noDedupe.storedCount, 2);

    assert.throws(() => unsetKey({ storeDir, scope: "commons/sites/custom", env: "prod", key: "LOCAL_ONLY", identity: owner }), /unset_requires_force/);
    const unsetDup = unsetKey({ storeDir, scope: "commons/sites/custom", env: "prod", key: "SHARED_PARENT_KEY", identity: owner });
    assert.equal(unsetDup.ok, true);
    assert.equal(unsetDup.nowInheritedFrom, "commons");

    const forced = unsetKey({ storeDir, scope: "commons/sites/custom", env: "prod", key: "LOCAL_ONLY", identity: owner, force: true });
    assert.equal(forced.ok, true);
    assert.equal(existsSync(envFilePath(storeDir, "commons/sites/custom", "prod")), false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("retireDotenv --allow-empty unlinks empty/comment-only .env and refuses non-comment junk lines", () => {
  const dir = mkdtempSync(join(tmpdir(), "vk-empty-"));
  try {
    const { storeDir, owner } = makeSyntheticStore(dir);
    const badPath = join(dir, "bad.env");
    writeFileSync(badPath, "STRAY_LINE_WITHOUT_EQUALS\n");
    assert.throws(
      () => retireDotenv({ storeDir, scope: "commons/tooling/sdk", env: "prod", dotenvPath: badPath, identity: owner, allowEmpty: true }),
      /dotenv_unrecognized_nonempty_lines/,
    );
    const emptyPath = join(dir, "empty.env");
    writeFileSync(emptyPath, "# blank placeholder\n\n");
    const res = retireDotenv({ storeDir, scope: "commons/tooling/sdk", env: "prod", dotenvPath: emptyPath, identity: owner, allowEmpty: true });
    assert.equal(res.ok, true);
    assert.equal(res.emptyFileRemoved, true);
    assert.equal(existsSync(emptyPath), false);
    assert.ok(listScopes(storeDir).includes("commons/tooling/sdk"));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
