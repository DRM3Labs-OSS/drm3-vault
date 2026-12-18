import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { generateIdentity, valueFingerprint } from "../lib/crypto.ts";
import { inspectKey, rotateKeyValue, updateKeyMeta } from "../lib/dossier.mjs";
import { moveDotenvKey } from "../lib/dotenv.mjs";
import { resolveScope } from "../lib/resolve.mjs";
import { writeSchemaProjection, writeScopeMeta, writeVaultMeta } from "../lib/store.mjs";

test("lifecycle dossier: move stamps origin_source + history, meta updates in place, rotate tracks fingerprint & drift", () => {
  const dir = mkdtempSync(join(tmpdir(), "vk-dossier-"));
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
    writeScopeMeta(storeDir, "commons", "Commons root");
    writeScopeMeta(storeDir, "commons/ops", "Ops child scope");
    writeSchemaProjection(storeDir, owner);

    const dotenvPath = join(dir, "ops-read.env");
    const secretV1 = "SYNTH_TOKEN_V1_0001";
    const secretV2 = "SYNTH_TOKEN_V2_0002";
    writeFileSync(dotenvPath, `API_TOKEN=${secretV1}\n`);

    moveDotenvKey({
      storeDir,
      scope: "commons",
      env: "prod",
      dotenvPath,
      key: "API_TOKEN",
      identity: owner,
      meta: {
        caller: "agent-ok",
        tier: "deploy",
        shape: "^SYNTH_TOKEN_",
        desc: "Synthetic scoped token",
        pushed: { "cf:worker": { hmac: valueFingerprint("API_TOKEN", secretV1), at: "2026-12-09T00:00:00Z" } },
      },
    });

    const d1 = inspectKey({ storeDir, key: "API_TOKEN", env: "prod", identity: owner, includeNotes: false });
    assert.equal(d1.length, 1);
    assert.match(d1[0].origin_source, /Migrated from .*ops-read\.env/);
    assert.equal(d1[0].history.length, 1);
    assert.equal(d1[0].history[0].action, "migrated");
    assert.equal(d1[0].sync[0].status, "synced");
    assert.equal(d1[0].used_in_scopes.length, 2);
    assert.ok(!JSON.stringify(d1).includes(secretV1));

    // Update owner/issuer metadata in place without changing value
    updateKeyMeta({
      storeDir,
      scope: "commons",
      env: "prod",
      key: "API_TOKEN",
      identity: owner,
      patch: { owner: "Acme Account (ops@acme.example)", issuer: "CF Dashboard -> API Tokens", caller: "human" },
      summary: "Recorded owner and tightened caller",
    });

    const afterMeta = resolveScope({ storeDir, scope: "commons", env: "prod", identity: owner, caller: "human" });
    const kMeta = afterMeta.keys.find((k) => k.name === "API_TOKEN");
    assert.equal(kMeta.value, secretV1);
    assert.equal(kMeta.owner, "Acme Account (ops@acme.example)");
    assert.equal(kMeta.caller, "human");
    assert.equal(kMeta.history.length, 2);
    assert.equal(kMeta.history[1].action, "meta_updated");

    // Shape guard rejects invalid rotation
    assert.throws(
      () => rotateKeyValue({ storeDir, scope: "commons", env: "prod", key: "API_TOKEN", newValue: "BAD_SHAPE", identity: owner }),
      /shape_mismatch/,
    );

    // Valid rotation logs prev_fingerprint -> fingerprint and flips pushed sync to drifted
    const rot = rotateKeyValue({
      storeDir,
      scope: "commons",
      env: "prod",
      key: "API_TOKEN",
      newValue: secretV2,
      identity: owner,
      reason: "Scheduled quarterly roll",
    });
    assert.equal(rot.ok, true);
    assert.notEqual(rot.prev_fingerprint, rot.fingerprint);

    const d2 = inspectKey({ storeDir, key: "API_TOKEN", env: "prod", identity: owner, includeNotes: true });
    assert.equal(d2[0].fingerprint, rot.fingerprint);
    assert.equal(d2[0].history.length, 3);
    assert.equal(d2[0].history[2].action, "rotated");
    assert.equal(d2[0].history[2].prev_fingerprint, rot.prev_fingerprint);
    assert.equal(d2[0].sync[0].status, "drifted");
    assert.ok(!JSON.stringify(d2).includes(secretV2));

    // schema.json stays free of owner/origin_source/history
    const schemaText = readFileSync(join(storeDir, "schema.json"), "utf8");
    assert.ok(!schemaText.includes("Acme Account"));
    assert.ok(!schemaText.includes("origin_source"));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
