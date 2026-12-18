// vk device: one vault on a second Mac. The new Mac's identity is made on it and kept in its Keychain; a Mac that opens
// the vault seals every file (scopes and harvest bundles) to it without touching the ciphertext; each refusal is
// pinned (an agent session, a declined Touch ID, a bad join code, a taken id or key, a file that does not open, the
// owner's Mac, a removal that would leave too few recipients); no private key or value is ever printed.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";
import { deviceAdd, deviceGate, deviceInit, deviceRemove } from "../lib/cli-device.ts";
import { encryptEnvelope, generateIdentity } from "../lib/crypto.ts";
import { addDevice, joinCode, listDevices, newDeviceIdentity, parseJoinCode, vaultFiles } from "../lib/device.ts";
import { harvestEnv, HARVEST_FORMAT, sealEnvelopeWeb } from "../lib/harvest-core.ts";
import { BUNDLE_FORMAT } from "../lib/harvest.ts";
import { setKeychainImpl } from "../lib/keychain.ts";
import { openBundle } from "../lib/recover.ts";
import { normalizeKeyEntry, readScopeEnv, readVaultMeta, recipientsFor, writeScopeEnv, writeVaultMeta } from "../lib/store.ts";

const V = { SYNTH_A: "SYNTH_value_a", SYNTH_B: "SYNTH_value_b", SYNTH_W: "SYNTH_worker_value" };
const k = (value: string) => normalizeKeyEntry({ value, caller: "agent-ok", tier: "read" });
const NO_AGENT = { PATH: process.env.PATH };
const snapshot = (dir: string) => vaultFiles(dir).map((f) => readFileSync(f.path, "utf8")).join("|") + readFileSync(join(dir, "vault.json"), "utf8");

async function setup({ synthetic = true, minRecipients = 2 } = {}) {
  const dir = mkdtempSync(join(tmpdir(), "vk-device-"));
  const storeDir = join(dir, "store");
  const owner = generateIdentity("owner");
  const recovery = generateIdentity("recovery");
  writeVaultMeta(storeDir, {
    format: "drm3-vault-store/v1", synthetic, min_recipients: minRecipients, envs: ["prod", "local"],
    ...(synthetic ? {} : { keychain_service: "drm3-vault/test" }),
    recipients: [owner, recovery].map((r) => ({ id: r.id, label: r.id, role: r.id, pub: r.pub, rules: [{ prefix: "*", envs: ["*"] }] })),
  });
  writeScopeEnv(storeDir, "s", "prod", { keys: { SYNTH_A: k(V.SYNTH_A) } });
  writeScopeEnv(storeDir, "s/app", "local", { keys: { SYNTH_B: k(V.SYNTH_B) } });
  const payload = { format: HARVEST_FORMAT, worker: "w", scope: "s/app", env: "prod", run_id: "run-1", secrets: { SYNTH_W: V.SYNTH_W } };
  const envelope = await sealEnvelopeWeb(payload, [owner, recovery], { scope: "s/app", env: harvestEnv("prod", "w") });
  const bundle = { format: BUNDLE_FORMAT, worker: "w", scope: "s/app", env: "prod", run_id: "run-1", count: 1, names: ["SYNTH_W"], envelope };
  mkdirSync(join(storeDir, "harvests", "w"), { recursive: true });
  writeFileSync(join(storeDir, "harvests", "w", "b.json"), JSON.stringify(bundle, null, 2) + "\n", { mode: 0o600 });
  return { dir, storeDir, owner, recovery };
}

test("a device added by the owner opens every scope file and harvest bundle; the ciphertext and other stanzas are untouched", async () => {
  const { dir, storeDir, owner, recovery } = await setup();
  try {
    const before = vaultFiles(storeDir).map((f) => f.get());
    const init = deviceInit({ storeDir, label: "Studio Mac", env: { CLAUDECODE: "1" } });
    const device = JSON.parse(readFileSync(join(storeDir, ".keys", "device.key"), "utf8"));
    assert.equal(init.device.id, device.id);
    assert.match(device.id, /^device-studio-mac-[0-9a-f]{4}$/);
    assert.equal(init.join_code.includes(device.sec), false, "the join code carries no private key");
    assert.equal(deviceInit({ storeDir, env: {} }).reused, true, "init again keeps the same identity");

    const r = deviceAdd({ storeDir, code: init.join_code, identity: owner, env: {} });
    assert.deepEqual([r.files, r.sealed, r.already, r.recipient_added], [3, 3, 0, true]);
    vaultFiles(storeDir).forEach((f, i) => {
      const e = f.get();
      for (const field of ["ciphertext", "nonce", "tag"]) assert.equal(e[field], before[i][field]);
      assert.deepEqual(e.recipients.slice(0, 2), before[i].recipients);
      assert.equal(e.recipients[2].id, device.id);
    });
    assert.equal(readScopeEnv(storeDir, "s", "prod", device).keys.SYNTH_A.value, V.SYNTH_A);
    assert.equal(readScopeEnv(storeDir, "s/app", "local", device).keys.SYNTH_B.value, V.SYNTH_B);
    const bundle = JSON.parse(readFileSync(join(storeDir, "harvests", "w", "b.json"), "utf8"));
    assert.equal(openBundle(bundle, device).SYNTH_W, V.SYNTH_W);
    assert.equal(openBundle(bundle, recovery).SYNTH_W, V.SYNTH_W);

    const meta = readVaultMeta(storeDir);
    assert.equal(meta.recipients.find((x: any) => x.id === device.id).role, "device");
    assert.equal(recipientsFor(meta, "s/new", "prod").length, 3, "a later write and a later harvest seal to the device too");
    writeScopeEnv(storeDir, "s/new", "prod", { keys: { SYNTH_A: k(V.SYNTH_A) } });
    assert.equal(readScopeEnv(storeDir, "s/new", "prod", device).keys.SYNTH_A.value, V.SYNTH_A);
    const again = deviceAdd({ storeDir, code: init.join_code, identity: owner, env: {} });
    assert.deepEqual([again.sealed, again.already, again.recipient_added], [0, 4, false], "a second run finishes, never duplicates");
    assert.deepEqual(listDevices(storeDir).recipients.map((x: any) => [x.role, x.sealed]), [["owner", 4], ["recovery", 4], ["device", 4]]);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("init, add and remove are refused in an agent session on a real store; add and remove ask one Touch ID", async () => {
  const { dir, storeDir, owner } = await setup({ synthetic: false });
  const agent = { CLAUDECODE: "1" };
  const code = joinCode(newDeviceIdentity("New Mac"));
  try {
    assert.throws(() => deviceGate({ synthetic: false }, null, agent), /human_only/);
    assert.throws(() => deviceInit({ storeDir, label: "x", env: agent }), /human_only/);
    assert.throws(() => deviceAdd({ storeDir, code, identity: owner, env: agent, ask: () => ({ ok: true }) }), /human_only/);
    const s0 = snapshot(storeDir);
    let asked = "";
    assert.throws(() => deviceAdd({ storeDir, code, identity: owner, env: {}, ask: (why: string) => { asked = why; return { ok: false, error: "cancelled" }; } }), /touch_id_refused/);
    assert.match(asked, /add the Mac "New Mac" \([0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}\) to the vault and seal all 3 files to it/);
    assert.equal(snapshot(storeDir), s0, "a declined Touch ID writes nothing");
    const added = deviceAdd({ storeDir, code, identity: owner, env: {}, ask: () => ({ ok: true }) });
    assert.throws(() => deviceRemove({ storeDir, id: added.device.id, identity: owner, env: agent, ask: () => ({ ok: true }) }), /human_only/);
    assert.throws(() => deviceRemove({ storeDir, id: added.device.id, identity: owner, env: {}, ask: () => ({ ok: false, error: "no" }) }), /touch_id_refused/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("init on a real store keeps the identity in the Keychain only, refuses the owner's Mac and never overwrites", async () => {
  const { dir, storeDir } = await setup({ synthetic: false });
  const slots = new Map<string, any>();
  const writes: string[] = [];
  setKeychainImpl({
    store: (svc: string, role: string, obj: any) => (writes.push(`${svc}/${role}`), slots.set(`${svc}/${role}`, obj)),
    load: (svc: string, role: string) => {
      const v = slots.get(`${svc}/${role}`);
      if (!v) throw new Error(`keychain_not_found: ${svc}/${role}`);
      return v;
    },
  });
  try {
    const r = deviceInit({ storeDir, label: "Second Mac", env: {} });
    assert.deepEqual(writes, ["drm3-vault/test/owner"], "the new Mac's identity sits in its own Keychain slot");
    assert.equal(existsSync(join(storeDir, ".keys")), false, "no key file on disk");
    assert.equal(JSON.stringify(r).includes("vksec1_"), false, "no private key in the output");
    assert.equal(deviceInit({ storeDir, env: {} }).join_code, r.join_code);
    assert.equal(writes.length, 1, "a second init reuses the identity and writes nothing");
    slots.set("drm3-vault/test/owner", generateIdentity("owner"));
    assert.throws(() => deviceInit({ storeDir, env: {} }), /this_mac_opens_the_vault/);
    assert.equal(writes.length, 1);
  } finally {
    setKeychainImpl(null);
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a bad join code, a taken id or key, and a file this Mac cannot open are refused before anything is written", async () => {
  const { dir, storeDir, owner } = await setup();
  try {
    const dev = newDeviceIdentity("Mac");
    const code = joinCode(dev);
    assert.throws(() => parseJoinCode("hello"), /invalid_join_code/);
    assert.throws(() => parseJoinCode(code.slice(0, -6)), /invalid_join_code/);
    const withSec = "vkjoin1_" + Buffer.from(JSON.stringify({ v: 1, id: dev.id, pub: dev.pub, sec: dev.sec })).toString("base64url");
    assert.throws(() => parseJoinCode(withSec), /carries a private key/);
    const badPub = "vkjoin1_" + Buffer.from(JSON.stringify({ v: 1, id: dev.id, pub: "vkpub1_AAAA" })).toString("base64url");
    assert.throws(() => parseJoinCode(badPub), /not an X25519 key/);
    assert.throws(() => addDevice({ storeDir, identity: owner, device: { ...parseJoinCode(code), pub: owner.pub } }), /device_key_taken/);

    deviceAdd({ storeDir, code, identity: owner, env: {} });
    const other = joinCode({ ...newDeviceIdentity("Mac"), id: dev.id });
    assert.throws(() => deviceAdd({ storeDir, code: other, identity: owner, env: {} }), /device_id_taken/);

    const tampered = join(storeDir, "scopes", "s", "app", "local.vk.json");
    const good = readFileSync(tampered, "utf8");
    const t = JSON.parse(good);
    t.ciphertext = (t.ciphertext[0] === "A" ? "B" : "A") + t.ciphertext.slice(1);
    writeFileSync(tampered, JSON.stringify(t));
    const s1 = snapshot(storeDir);
    assert.throws(() => deviceAdd({ storeDir, code: joinCode(newDeviceIdentity("Third")), identity: owner, env: {} }), /authenticate/);
    assert.equal(snapshot(storeDir), s1, "a file whose ciphertext does not open is never sealed to anyone new");
    writeFileSync(tampered, good);

    const stranger = generateIdentity("stranger");
    const meta = readVaultMeta(storeDir);
    const p = join(storeDir, "scopes", "s", "prod.vk.json");
    writeFileSync(p, JSON.stringify(encryptEnvelope({ scope: "s", env: "prod", keys: {} }, [stranger, generateIdentity("x")], { scope: "s", env: "prod" })));
    const s0 = snapshot(storeDir);
    assert.throws(() => deviceAdd({ storeDir, code: joinCode(newDeviceIdentity("Third")), identity: owner, env: {} }), /not_authorized_recipient/);
    assert.equal(snapshot(storeDir), s0, "nothing is written unless every file opens");
    assert.equal(readVaultMeta(storeDir).recipients.length, meta.recipients.length);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("remove seals every file again without the device, and refuses the owner, itself, and too few recipients", async () => {
  const { dir, storeDir, owner, recovery } = await setup();
  try {
    const init = deviceInit({ storeDir, label: "Lost Mac", env: {} });
    const device = JSON.parse(readFileSync(join(storeDir, ".keys", "device.key"), "utf8"));
    deviceAdd({ storeDir, code: init.join_code, identity: owner, env: {} });
    assert.throws(() => deviceRemove({ storeDir, id: "owner", identity: recovery, env: {} }), /not_a_device/);
    assert.throws(() => deviceRemove({ storeDir, id: device.id, identity: device, env: {} }), /cannot_remove_self/);
    const strict = readVaultMeta(storeDir);
    writeVaultMeta(storeDir, { ...strict, min_recipients: 3 });
    assert.throws(() => deviceRemove({ storeDir, id: device.id, identity: owner, env: {} }), /insufficient_recipients/);
    writeVaultMeta(storeDir, strict);

    const r = deviceRemove({ storeDir, id: device.id, identity: owner, env: {} });
    assert.equal(r.resealed, 3);
    assert.throws(() => readScopeEnv(storeDir, "s", "prod", device), /not_authorized_recipient/);
    assert.equal(readScopeEnv(storeDir, "s", "prod", recovery).keys.SYNTH_A.value, V.SYNTH_A);
    assert.equal(openBundle(JSON.parse(readFileSync(join(storeDir, "harvests", "w", "b.json"), "utf8")), owner).SYNTH_W, V.SYNTH_W);
    assert.equal(readVaultMeta(storeDir).recipients.some((x: any) => x.id === device.id), false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("vk device init, add and list print no private key and no value", async () => {
  const { dir, storeDir, owner } = await setup();
  try {
    mkdirSync(join(storeDir, ".keys"), { recursive: true });
    writeFileSync(join(storeDir, ".keys", "owner.key"), JSON.stringify(owner), { mode: 0o600 });
    const vk = fileURLToPath(new URL("../bin/vk.mjs", import.meta.url));
    const run = (...args: string[]) => spawnSync(process.execPath, [vk, ...args, "--store", storeDir], { encoding: "utf8", env: NO_AGENT });
    const init = run("device", "init", "--label", "CLI Mac");
    assert.equal(init.status, 0, init.stderr);
    const keys = readdirSync(join(storeDir, ".keys")).map((f) => JSON.parse(readFileSync(join(storeDir, ".keys", f), "utf8")).sec);
    const add = run("device", "add", JSON.parse(init.stdout).join_code, "--identity", join(storeDir, ".keys", "owner.key"));
    assert.equal(add.status, 0, add.stderr);
    assert.equal(JSON.parse(add.stdout).sealed, 3);
    const list = run("device", "list");
    const all = [init, add, list].map((x) => x.stdout + x.stderr).join("\n");
    for (const secret of [...keys, ...Object.values(V)]) assert.equal(all.includes(secret), false);
    assert.equal(JSON.parse(list.stdout).recipients.filter((x: any) => x.sealed === 3).length, 3);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
