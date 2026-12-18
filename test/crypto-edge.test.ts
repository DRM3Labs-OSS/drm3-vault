import test from "node:test";
import assert from "node:assert/strict";
import { decryptEnvelope, encryptEnvelope, generateIdentity } from "../lib/crypto.ts";
import { loadKeychainIdentity } from "../lib/keychain.mjs";

function flipByteB64Url(b64: string): string {
  const buf = Buffer.from(b64, "base64url");
  buf[0] ^= 0xff;
  return buf.toString("base64url");
}

test("envelope decryption rejects tampered ciphertext, nonce, auth tag, wrapped DEK, and ephemeral key", () => {
  const owner = generateIdentity("owner");
  const recovery = generateIdentity("recovery");
  const env = encryptEnvelope(
    { scope: "platform", env: "prod", keys: { SYNTH_K: { value: "SYNTH_SECRET" } } },
    [owner, recovery],
    { scope: "platform", env: "prod" },
  );

  assert.equal(decryptEnvelope(env, owner, "platform", "prod").keys.SYNTH_K.value, "SYNTH_SECRET");

  assert.throws(() => decryptEnvelope({ ...env, ciphertext: flipByteB64Url(env.ciphertext) }, owner, "platform", "prod"));
  assert.throws(() => decryptEnvelope({ ...env, nonce: flipByteB64Url(env.nonce) }, owner, "platform", "prod"));
  assert.throws(() => decryptEnvelope({ ...env, tag: flipByteB64Url(env.tag) }, owner, "platform", "prod"));

  const badDek = structuredClone(env);
  badDek.recipients[0].mk = flipByteB64Url(badDek.recipients[0].mk);
  assert.throws(() => decryptEnvelope(badDek, owner, "platform", "prod"));

  const badTag = structuredClone(env);
  badTag.recipients[0].tag = flipByteB64Url(badTag.recipients[0].tag);
  assert.throws(() => decryptEnvelope(badTag, owner, "platform", "prod"));

  const badEph = structuredClone(env);
  badEph.recipients[0].eph = flipByteB64Url(badEph.recipients[0].eph);
  assert.throws(() => decryptEnvelope(badEph, owner, "platform", "prod"));

  // Recovery still opens intact copy even if owner stanza was corrupted
  assert.equal(decryptEnvelope(badDek, recovery, "platform", "prod").keys.SYNTH_K.value, "SYNTH_SECRET");
});

test("keychain loader rejects corrupt JSON and incomplete identity objects cleanly", () => {
  assert.throws(
    () =>
      loadKeychainIdentity("acme/prod", "owner", {
        platform: "linux",
        runner: () => ({ status: 0, stdout: "{not-json", stderr: "" }),
      }),
    /keychain_corrupt/,
  );

  assert.throws(
    () =>
      loadKeychainIdentity("acme/prod", "owner", {
        platform: "linux",
        runner: () => ({ status: 0, stdout: JSON.stringify({ id: "owner" }), stderr: "" }),
      }),
    /keychain_invalid_identity/,
  );

  assert.throws(
    () => loadKeychainIdentity("acme/prod", "owner", { platform: "freebsd" }),
    /unsupported_keychain_platform/,
  );
});
