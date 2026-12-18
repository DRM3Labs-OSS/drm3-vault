import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { generateIdentity } from "../lib/crypto.ts";
import { setKeychainImpl } from "../lib/keychain.mjs";
import { setBiometricImpl } from "../lib/biometric.mjs";
import { exportRecoveryIdentity } from "../lib/cli-recovery.ts";
import { resolveScope } from "../lib/resolve.mjs";
import { normalizeKeyEntry, writeSchemaProjection, writeScopeEnv, writeVaultMeta } from "../lib/store.mjs";

test("V1: vk recovery export is human-only, requires unlock, exports once and removes recovery from Keychain", () => {
  const dir = mkdtempSync(join(tmpdir(), "vk-rec-"));
  const owner = generateIdentity("owner");
  const recovery = generateIdentity("recovery");
  const bag = new Map<string, unknown>([
    ["acme/prod:owner", owner],
    ["acme/prod:recovery", recovery],
  ]);

  setKeychainImpl({
    store: (s: string, r: string, v: unknown) => bag.set(`${s}:${r}`, v),
    load: (s: string, r: string) => {
      const v = bag.get(`${s}:${r}`);
      if (!v) throw new Error(`keychain_not_found: ${s}/${r}`);
      return v;
    },
    remove: (s: string, r: string) => bag.delete(`${s}:${r}`),
  });

  try {
    writeVaultMeta(dir, {
      format: "drm3-vault-store/v1",
      synthetic: false,
      min_recipients: 2,
      keychain_service: "acme/prod",
      envs: ["prod"],
      recipients: [
        { id: owner.id, label: "Owner", role: "owner", pub: owner.pub, rules: [{ prefix: "*", envs: ["*"] }] },
        { id: recovery.id, label: "Recovery", role: "recovery", pub: recovery.pub, rules: [{ prefix: "*", envs: ["*"] }] },
      ],
    });

    // Agent session is refused
    assert.throws(
      () => exportRecoveryIdentity(dir, { env: { CLAUDECODE: "1" } }),
      /recovery_agent_refused/,
    );

    // Declined human gate is refused and keeps recovery in Keychain
    setBiometricImpl(() => ({ ok: false, error: "cancelled" }));
    assert.throws(() => exportRecoveryIdentity(dir, { env: {} }), /touch_id_refused/);
    assert.equal(bag.has("acme/prod:recovery"), true);

    // Approved human gate exports recovery and removes it from Keychain
    let promptReason = "";
    setBiometricImpl((reason: string) => { promptReason = reason; return { ok: true }; });
    const exported = exportRecoveryIdentity(dir, { env: {} });
    assert.equal(promptReason, "export the offline recovery identity");
    assert.deepEqual(exported.identity, recovery);
    assert.equal(exported.removedFromKeychain, true);
    assert.equal(bag.has("acme/prod:recovery"), false);
    assert.equal(bag.has("acme/prod:owner"), true);
  } finally {
    setBiometricImpl(null);
    setKeychainImpl(null);
    rmSync(dir, { recursive: true, force: true });
  }
});

test("V2: caller=ci withholds human, spend, and root-crypto keys even when decrypted", () => {
  const dir = mkdtempSync(join(tmpdir(), "vk-ci-"));
  const owner = generateIdentity("owner");
  const recovery = generateIdentity("recovery");
  try {
    writeVaultMeta(dir, {
      format: "drm3-vault-store/v1",
      synthetic: true,
      min_recipients: 2,
      envs: ["prod"],
      recipients: [
        { id: owner.id, label: "Owner", role: "owner", pub: owner.pub, rules: [{ prefix: "*", envs: ["*"] }] },
        { id: recovery.id, label: "Recovery", role: "recovery", pub: recovery.pub, rules: [{ prefix: "*", envs: ["*"] }] },
      ],
    });
    writeScopeEnv(dir, "platform", "prod", {
      scope_note: "",
      keys: {
        SYNTH_CI_DEPLOY: normalizeKeyEntry({ value: "SYNTH_OK", caller: "ci", tier: "deploy" }),
        SYNTH_AGENT_READ: normalizeKeyEntry({ value: "SYNTH_READ", caller: "agent-ok", tier: "read" }),
        SYNTH_SPEND: normalizeKeyEntry({ value: "SYNTH_NO_SPEND", caller: "ci", tier: "spend" }),
        SYNTH_HUMAN: normalizeKeyEntry({ value: "SYNTH_NO_HUMAN", caller: "human", tier: "write" }),
        SYNTH_ROOT: normalizeKeyEntry({ value: "SYNTH_NO_ROOT", caller: "ci", tier: "root-crypto" }),
      },
    });
    writeSchemaProjection(dir, owner);

    const res = resolveScope({ storeDir: dir, scope: "platform", env: "prod", identity: owner, caller: "ci" });
    assert.deepEqual(res.keys.map((k: { name: string }) => k.name).sort(), ["SYNTH_AGENT_READ", "SYNTH_CI_DEPLOY"]);
    assert.deepEqual(res.withheld.map((w: { name: string }) => w.name).sort(), ["SYNTH_HUMAN", "SYNTH_ROOT", "SYNTH_SPEND"]);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
