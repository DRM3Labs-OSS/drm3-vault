// One vault on more than one Mac. Each Mac makes its own X25519 identity and keeps it in its own Keychain; a Mac that
// already opens the vault seals every file to the new Mac's PUBLIC key too (a new stanza beside the others: the
// ciphertext and the other stanzas are not touched). No private key ever leaves the Mac that made it: the only thing
// carried between Macs is the join code (an id, a label and a public key) and the store's git history.
import { createHash, randomBytes } from "node:crypto";
import { existsSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, relative, resolve, sep } from "node:path";
import { addEnvelopeRecipient, decryptEnvelope, encryptEnvelope, generateIdentity, publicKeyFromEncoded } from "./crypto.ts";
import { harvestEnv } from "./harvest-core.ts";
import { readVaultMeta, writeVaultMeta } from "./store.mjs";

export const JOIN_PREFIX = "vkjoin1_";
const ID_RE = /^device-[a-z0-9-]{1,40}$/;

/** A short, stable fingerprint of a public key, read aloud or compared by eye on both Macs: XXXX-XXXX-XXXX-XXXX. */
export function deviceFingerprint(pub: string): string {
  publicKeyFromEncoded(pub);
  return createHash("sha256").update(pub).digest("hex").slice(0, 16).toUpperCase().match(/.{4}/g)!.join("-");
}

/** A fresh identity for this Mac: `device-<label>-<4 hex>`, its label kept beside it. */
export function newDeviceIdentity(label: string) {
  const slug = String(label || "").toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 24) || "mac";
  return { ...generateIdentity(`device-${slug}-${randomBytes(2).toString("hex")}`), label: String(label || "Mac").slice(0, 60) };
}

/** The join code a new Mac hands to a Mac that opens the vault: public fields only, never `sec`. */
export function joinCode(identity: { id: string; label?: string; pub: string }): string {
  const body = { v: 1, id: identity.id, label: identity.label || "", pub: identity.pub };
  return JOIN_PREFIX + Buffer.from(JSON.stringify(body), "utf8").toString("base64url");
}

export function parseJoinCode(code: string) {
  const s = String(code || "").trim();
  if (!s.startsWith(JOIN_PREFIX)) throw new Error(`invalid_join_code: a join code starts with ${JOIN_PREFIX} (vk device init prints it on the new Mac)`);
  let j: any;
  try {
    j = JSON.parse(Buffer.from(s.slice(JOIN_PREFIX.length), "base64url").toString("utf8"));
  } catch {
    throw new Error("invalid_join_code: it does not read; copy it whole from the new Mac");
  }
  if (j && "sec" in j) throw new Error("invalid_join_code: it carries a private key; never carry one, make a new code with vk device init");
  if (j?.v !== 1 || !ID_RE.test(String(j.id)) || typeof j.pub !== "string") throw new Error("invalid_join_code: it names no device id and public key");
  try {
    publicKeyFromEncoded(j.pub);
  } catch {
    throw new Error("invalid_join_code: its public key is not an X25519 key");
  }
  return { id: j.id as string, label: String(j.label || "").slice(0, 60), pub: j.pub as string, fingerprint: deviceFingerprint(j.pub) };
}

export interface VaultFile {
  path: string;
  kind: "scope" | "harvest";
  scope: string;
  env: string;
  get: () => any;
  set: (envelope: any) => void;
}

function walk(dir: string, fn: (p: string) => void) {
  if (!existsSync(dir)) return;
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, e.name);
    if (e.isDirectory()) walk(p, fn);
    else fn(p);
  }
}

const writeJson = (p: string, body: unknown) => writeFileSync(p, JSON.stringify(body, null, 2) + "\n", { encoding: "utf8", mode: 0o600 });

/** Every envelope in the store: each scope's `<env>.vk.json`, and each harvest bundle's sealed envelope. */
export function vaultFiles(storeDir: string): VaultFile[] {
  const root = resolve(storeDir);
  const out: VaultFile[] = [];
  walk(join(root, "scopes"), (p) => {
    const m = p.match(/([a-z0-9_-]+)\.vk\.json$/);
    if (!m) return;
    const scope = relative(join(root, "scopes"), p).split(sep).slice(0, -1).join("/");
    out.push({ path: p, kind: "scope", scope, env: m[1], get: () => JSON.parse(readFileSync(p, "utf8")), set: (e) => writeJson(p, e) });
  });
  walk(join(root, "harvests"), (p) => {
    if (!p.endsWith(".json")) return;
    const b = JSON.parse(readFileSync(p, "utf8"));
    if (!b?.envelope) return;
    out.push({
      path: p, kind: "harvest", scope: b.scope, env: harvestEnv(b.env, b.worker),
      get: () => JSON.parse(readFileSync(p, "utf8")).envelope,
      set: (e) => writeJson(p, { ...JSON.parse(readFileSync(p, "utf8")), envelope: e }),
    });
  });
  return out.sort((a, b) => a.path.localeCompare(b.path));
}

/**
 * Seal every file to the device and name it in vault.json. Every file is opened and checked first; nothing is written
 * unless all of them open with `identity`. Files are written before vault.json, so a run cut short is finished by
 * running it again (a file already sealed to the device is left as it is).
 */
export function addDevice({ storeDir, identity, device, nowIso = new Date().toISOString() }: any) {
  const meta = readVaultMeta(storeDir);
  const recipients = meta.recipients || [];
  const same = recipients.find((r: any) => r.id === device.id);
  if (same && same.pub !== device.pub) throw new Error(`device_id_taken: ${device.id} is already in the vault with another key`);
  const twin = recipients.find((r: any) => r.pub === device.pub && r.id !== device.id);
  if (twin) throw new Error(`device_key_taken: that public key is already in the vault as ${twin.id}`);
  const files = vaultFiles(storeDir);
  const planned = files.map((f) => ({ f, ...addEnvelopeRecipient(f.get(), identity, device, f.scope, f.env) }));
  for (const p of planned) if (p.added) p.f.set(p.envelope);
  if (!same) {
    const entry = { id: device.id, label: device.label, role: "device", pub: device.pub, rules: [{ prefix: "*", envs: ["*"] }], added_at: nowIso };
    writeVaultMeta(storeDir, { ...meta, recipients: [...recipients, entry] });
  }
  const sealed = planned.filter((p) => p.added).length;
  return { device: { id: device.id, label: device.label, fingerprint: device.fingerprint }, files: files.length, sealed, already: files.length - sealed, recipient_added: !same };
}

/**
 * Take a device out: every file it could open is sealed again under a fresh key to the other recipients, then it
 * leaves vault.json. What it read before stays read, and git history keeps the old files: rotate what matters.
 */
export function removeDevice({ storeDir, identity, id }: any) {
  const meta = readVaultMeta(storeDir);
  const rec = (meta.recipients || []).find((r: any) => r.id === id);
  if (!rec) throw new Error(`device_not_found: ${id} is not in the vault (vk device list)`);
  if (rec.role !== "device") throw new Error(`not_a_device: ${id} is the vault's ${rec.role}; only an added device is taken out this way`);
  if (identity.id === id) throw new Error("cannot_remove_self: take a Mac out from another Mac that opens the vault");
  const rest = meta.recipients.filter((r: any) => r.id !== id);
  const byId = new Map(rest.map((r: any) => [r.id, r]));
  const minRec = meta.min_recipients ?? 2;
  const planned: { f: VaultFile; envelope: any }[] = [];
  for (const f of vaultFiles(storeDir)) {
    const env = f.get();
    if (!(env.recipients || []).some((s: any) => s.id === id)) continue;
    const recs = env.recipients.filter((s: any) => s.id !== id).map((s: any) => byId.get(s.id)).filter(Boolean);
    if (recs.length < minRec) throw new Error(`insufficient_recipients: ${relative(resolve(storeDir), f.path)} would keep ${recs.length}, requires ${minRec}`);
    planned.push({ f, envelope: encryptEnvelope(decryptEnvelope(env, identity, f.scope, f.env), recs, { scope: f.scope, env: f.env, minRecipients: minRec }) });
  }
  for (const p of planned) p.f.set(p.envelope);
  writeVaultMeta(storeDir, { ...meta, recipients: rest });
  return { removed: { id, label: rec.label || "", fingerprint: deviceFingerprint(rec.pub) }, resealed: planned.length };
}

/** Who can open the vault, and how many of its files each is sealed to. Public fields only. */
export function listDevices(storeDir: string) {
  const meta = readVaultMeta(storeDir);
  const files = vaultFiles(storeDir);
  const ids = files.map((f) => new Set((f.get().recipients || []).map((s: any) => s.id)));
  return {
    files: files.length,
    recipients: (meta.recipients || []).map((r: any) => ({
      id: r.id, label: r.label || "", role: r.role || "", fingerprint: deviceFingerprint(r.pub), added_at: r.added_at || null,
      sealed: ids.filter((s) => s.has(r.id)).length,
    })),
  };
}
