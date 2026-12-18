// vk wallet new: keccak and address derivation against published vectors, a sealed bundle that never carries the
// key in the clear, recover filing the key human-only at tier spend with its address beside it, and no replacing.
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { generateIdentity } from "../lib/crypto.ts";
import { keccak256 } from "../lib/keccak.ts";
import { mergeHarvest, openBundle, readBundle } from "../lib/recover.ts";
import { unlockReason } from "../lib/recover-batch.ts";
import { resolveScope } from "../lib/resolve.mjs";
import { normalizeKeyEntry, readScopeEnv, writeSchemaProjection, writeScopeEnv, writeVaultMeta } from "../lib/store.mjs";
import { addressFromPrivateKey, addressKeyName, newWallet, sealNewWallet, toChecksumAddress } from "../lib/wallet.ts";

const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const utf8 = (s: string) => new TextEncoder().encode(s);

test("keccak256 matches the published vectors, across the 136-byte block edge", () => {
  assert.equal(hex(keccak256(utf8(""))), "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470");
  assert.equal(hex(keccak256(utf8("abc"))), "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45");
  assert.equal(hex(keccak256(utf8("The quick brown fox jumps over the lazy dog"))), "4d741b6f1eb29cb2a9b9911c82f56fa8d73b04959d3d9d222895df6c0b28aa15");
  assert.equal(keccak256(new Uint8Array(135)).length, 32);
  assert.notEqual(hex(keccak256(new Uint8Array(136))), hex(keccak256(new Uint8Array(137))));
});

test("addresses: private key 1 and 2, and the EIP-55 checksum examples", () => {
  assert.equal(addressFromPrivateKey(`0x${"0".repeat(63)}1`), "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf");
  assert.equal(addressFromPrivateKey(`0x${"0".repeat(63)}2`), "0x2B5AD5c4795c026514f8317c7a215E218DcCD6cF");
  for (const a of ["0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed", "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359", "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB", "0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb"]) {
    assert.equal(toChecksumAddress(a.toLowerCase()), a);
  }
  assert.throws(() => addressFromPrivateKey("0x1234"), /wallet_key_invalid/);
  const w = newWallet();
  assert.match(w.privateKey, /^0x[0-9a-f]{64}$/);
  assert.equal(addressFromPrivateKey(w.privateKey), w.address);
  assert.equal(addressKeyName("PAYER_PRIVATE_KEY"), "PAYER_ADDRESS");
  assert.equal(addressKeyName("PAYER"), "PAYER_ADDRESS");
});

function store() {
  const dir = mkdtempSync(join(tmpdir(), "vk-wallet-"));
  const storeDir = join(dir, "store");
  const owner = generateIdentity("owner");
  const recovery = generateIdentity("recovery");
  writeVaultMeta(storeDir, {
    format: "drm3-vault-store/v1", synthetic: true, min_recipients: 2, envs: ["prod"],
    recipients: [owner, recovery].map((r) => ({ id: r.id, role: r.id, pub: r.pub, rules: [{ prefix: "*", envs: ["*"] }] })),
  });
  writeScopeEnv(storeDir, "s", "prod", { keys: { SYNTH_TAKEN_KEY: normalizeKeyEntry({ value: "SYNTH_x", caller: "agent-ok", tier: "read" }) } });
  writeSchemaProjection(storeDir, owner);
  return { dir, storeDir, owner };
}

test("a new wallet is sealed with the vault's public keys and never written in the clear; recover files it", async () => {
  const { dir, storeDir, owner } = store();
  try {
    const res = await sealNewWallet({ storeDir, scope: "s/m", env: "prod", name: "SYNTH_PRIVATE_KEY", label: "test" });
    assert.deepEqual(res.names, ["SYNTH_ADDRESS", "SYNTH_PRIVATE_KEY"]);
    const bundle = readBundle(res.bundle);
    assert.equal(bundle.address, res.address);
    assert.match(unlockReason([bundle]), /take in the new wallet 0x[0-9a-fA-F]{40} into s\/m:prod/);
    const secrets = openBundle(bundle, owner);
    assert.equal(addressFromPrivateKey(secrets.SYNTH_PRIVATE_KEY), res.address);
    const onDisk = readFileSync(res.bundle, "utf8");
    assert.ok(!onDisk.includes(secrets.SYNTH_PRIVATE_KEY.slice(2)), "the key never appears in the bundle file");

    const report = mergeHarvest({ storeDir, bundle, secrets, identity: owner });
    assert.deepEqual(report.added.map((k) => k.name), ["SYNTH_ADDRESS", "SYNTH_PRIVATE_KEY"]);
    const keys = readScopeEnv(storeDir, "s/m", "prod", owner).keys;
    assert.equal(keys.SYNTH_PRIVATE_KEY.caller, "human");
    assert.equal(keys.SYNTH_PRIVATE_KEY.tier, "spend");
    assert.equal(keys.SYNTH_ADDRESS.value, res.address);
    const agent = resolveScope({ storeDir, scope: "s/m", env: "prod", identity: owner, caller: "agent" });
    assert.ok(agent.keys.some((k: any) => k.name === "SYNTH_ADDRESS"), "an agent may read the address");
    assert.ok(!agent.keys.some((k: any) => k.name === "SYNTH_PRIVATE_KEY"), "an agent never gets the key");

    await assert.rejects(sealNewWallet({ storeDir, scope: "s/m", env: "prod", name: "SYNTH_PRIVATE_KEY" }), /wallet_name_taken/);
    await assert.rejects(sealNewWallet({ storeDir, scope: "s/m", env: "prod", name: "SYNTH_TAKEN_KEY" }), /wallet_name_taken/);
    await assert.rejects(sealNewWallet({ storeDir, scope: "s/m", env: "prod", name: "lower" }), /wallet_name_invalid/);
    const again = mergeHarvest({ storeDir, bundle, secrets, identity: owner });
    assert.equal(again.added.length, 0);
    assert.equal(again.held_back.length, 2);
    assert.equal(readScopeEnv(storeDir, "s/m", "prod", owner).keys.SYNTH_PRIVATE_KEY.value, secrets.SYNTH_PRIVATE_KEY);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
