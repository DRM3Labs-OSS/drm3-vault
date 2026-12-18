import assert from "node:assert/strict";
import test from "node:test";
import { decryptEnvelope, encryptEnvelope, generateIdentity, valueFingerprint } from "../lib/crypto.ts";

test("multi-recipient wrap/unwrap works for owner and recovery, rejects stranger", () => {
  const owner = generateIdentity("owner");
  const recovery = generateIdentity("recovery");
  const stranger = generateIdentity("stranger");

  const payload = { keys: { DEMO_KEY: { value: "SYNTH_SECRET_VALUE" } } };
  const env = encryptEnvelope(payload, [owner, recovery], { scope: "commons/ingest", env: "prod" });

  assert.equal(env.recipients.length, 2);
  assert.deepEqual(decryptEnvelope(env, owner, "commons/ingest", "prod"), payload);
  assert.deepEqual(decryptEnvelope(env, recovery, "commons/ingest", "prod"), payload);

  assert.throws(
    () => decryptEnvelope(env, stranger, "commons/ingest", "prod"),
    /not_authorized_recipient/,
  );
});

test("requires at least 2 recipients by default (prevents single-laptop lockout)", () => {
  const owner = generateIdentity("owner");
  assert.throws(
    () => encryptEnvelope({ a: 1 }, [owner], { scope: "commons", env: "prod" }),
    /at least 2 recipients required/,
  );
});

test("AAD scope/env swap attack is refused even when header fields are tampered", () => {
  const owner = generateIdentity("owner");
  const recovery = generateIdentity("recovery");
  const env = encryptEnvelope({ keys: {} }, [owner, recovery], { scope: "commons/ingest", env: "local" });

  assert.throws(
    () => decryptEnvelope(env, owner, "commons/ingest", "prod"),
    /envelope_scope_mismatch/,
  );

  // Attacker rewrites envelope headers to trick prod loader into accepting local ciphertext
  const swapped = { ...env, env: "prod" };
  assert.throws(
    () => decryptEnvelope(swapped, owner, "commons/ingest", "prod"),
    /not_authorized_recipient/,
  );
});

test("valueFingerprint is deterministic and non-reversible", () => {
  const fp1 = valueFingerprint("KEY_A", "SYNTH_VAL_1");
  const fp2 = valueFingerprint("KEY_A", "SYNTH_VAL_1");
  const fp3 = valueFingerprint("KEY_B", "SYNTH_VAL_1");
  assert.equal(fp1, fp2);
  assert.notEqual(fp1, fp3);
  assert.equal(fp1.length, 16);
  assert.ok(!fp1.includes("SYNTH_VAL_1"));
});
