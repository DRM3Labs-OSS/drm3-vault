// `vk wallet new`: make an Ethereum wallet (secp256k1) and seal it straight to the vault, so the private key never
// reaches a screen, a log, a file in the clear or an agent's context. Agent-safe like `vk harvest-cf`: it uses the
// vault's PUBLIC keys only and writes a sealed bundle under the store's harvests/wallet/. The owner takes it in with
// `vk recover` (one Touch ID); the key is filed caller "human", tier "spend", and its address beside it for anyone.
import { createECDH, randomBytes } from "node:crypto";
import { mkdirSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { HARVEST_FORMAT, harvestEnv, sealEnvelopeWeb } from "./harvest-core.ts";
import { BUNDLE_FORMAT } from "./harvest.ts";
import { keccak256 } from "./keccak.ts";
import { assertValidEnv, assertValidScope, readSchemaProjection, readVaultMeta, recipientsFor } from "./store.mjs";

/** The `worker` a wallet bundle names: bundles share the harvest format, so recover and its checks apply unchanged. */
export const WALLET_SOURCE = "wallet";
const NAME_RE = /^[A-Z][A-Z0-9_]*$/;
const hex = (b: Uint8Array): string => Buffer.from(b).toString("hex");

/** EIP-55 mixed-case checksum of a 20-byte address. */
export function toChecksumAddress(address: string): string {
  const a = String(address).replace(/^0x/i, "").toLowerCase();
  if (!/^[0-9a-f]{40}$/.test(a)) throw new Error("wallet_address_invalid: 20 bytes of hex expected");
  const h = hex(keccak256(new TextEncoder().encode(a)));
  let out = "0x";
  for (let i = 0; i < 40; i++) out += Number.parseInt(h[i], 16) >= 8 ? a[i].toUpperCase() : a[i];
  return out;
}

/** The checksummed address of a secp256k1 private key (0x + 64 hex). */
export function addressFromPrivateKey(privateKey: string): string {
  const clean = String(privateKey).replace(/^0x/i, "");
  if (!/^[0-9a-fA-F]{64}$/.test(clean)) throw new Error("wallet_key_invalid: 32 bytes of hex expected");
  const ecdh = createECDH("secp256k1");
  ecdh.setPrivateKey(Buffer.from(clean, "hex"));
  const pub = ecdh.getPublicKey(); // 0x04 || x || y
  return toChecksumAddress(hex(keccak256(pub.subarray(1))).slice(24));
}

/** A new wallet. The caller seals the key at once and never prints it. */
export function newWallet(): { privateKey: string; address: string } {
  const ecdh = createECDH("secp256k1");
  ecdh.generateKeys();
  const privateKey = `0x${ecdh.getPrivateKey("hex").padStart(64, "0")}`;
  return { privateKey, address: addressFromPrivateKey(privateKey) };
}

/** The key that holds the public address beside a wallet key: FOO_PRIVATE_KEY and FOO_KEY give FOO_ADDRESS. */
export function addressKeyName(name: string): string {
  const base = name.replace(/_PRIVATE_KEY$/, "").replace(/_KEY$/, "");
  return `${base || name}_ADDRESS`;
}

/** Names the scope or a scope above it already defines, from the public schema projection (no decryption). */
export function namesTaken(storeDir: string, scope: string, names: string[]): string[] {
  const schema = readSchemaProjection(storeDir);
  const taken: string[] = [];
  for (const [s, info] of Object.entries<any>(schema.scopes || {})) {
    if (s !== scope && !scope.startsWith(`${s}/`)) continue;
    for (const n of names) if (info?.keys?.[n]) taken.push(`${n} (in ${s})`);
  }
  return taken;
}

export interface WalletBundleResult {
  address: string;
  bundle: string;
  scope: string;
  env: string;
  names: string[];
  run_id: string;
}

/** Make a wallet and write it sealed to the vault's recipients. Returns the address and the bundle path, never the key. */
export async function sealNewWallet(o: { storeDir: string; scope: string; env: string; name: string; label?: string; now?: Date }): Promise<WalletBundleResult> {
  const { storeDir, scope, env, name } = o;
  assertValidScope(scope);
  assertValidEnv(env);
  if (!NAME_RE.test(name)) throw new Error(`wallet_name_invalid: ${name} (UPPER_SNAKE_CASE)`);
  const addrName = addressKeyName(name);
  const taken = namesTaken(storeDir, scope, [name, addrName]);
  if (taken.length) throw new Error(`wallet_name_taken: ${taken.join(", ")}; a new wallet never replaces a key`);

  const meta = readVaultMeta(storeDir);
  const recipients = recipientsFor(meta, scope, env).map((r: any) => ({ id: r.id, pub: r.pub }));
  const minRecipients = meta.min_recipients ?? 2;
  if (recipients.length < minRecipients) throw new Error(`insufficient_recipients: ${scope}:${env} has ${recipients.length}, requires ${minRecipients}`);

  const now = o.now ?? new Date();
  const runId = `wallet-${now.toISOString().replace(/[:.]/g, "-")}-${randomBytes(4).toString("hex")}`;
  const wallet = newWallet();
  if (addressFromPrivateKey(wallet.privateKey) !== wallet.address) throw new Error("wallet_self_check_failed");
  const secrets = { [name]: wallet.privateKey, [addrName]: wallet.address };
  const names = Object.keys(secrets).sort();
  const label = o.label ? String(o.label).slice(0, 200) : "";
  const payload = {
    format: HARVEST_FORMAT, kind: WALLET_SOURCE, worker: WALLET_SOURCE, scope, env, run_id: runId, version_id: null,
    harvested_at: now.toISOString(), address: wallet.address, label, secrets,
  };
  const envelope = await sealEnvelopeWeb(payload, recipients, { scope, env: harvestEnv(env, WALLET_SOURCE), minRecipients });
  const bundle = {
    format: BUNDLE_FORMAT, kind: WALLET_SOURCE, worker: WALLET_SOURCE, scope, env, run_id: runId,
    harvested_at: now.toISOString(), count: names.length, names, address: wallet.address, key_name: name, address_name: addrName, label, envelope,
  };
  const dir = join(resolve(storeDir), "harvests", WALLET_SOURCE);
  mkdirSync(dir, { recursive: true });
  const path = join(dir, `${runId}.json`);
  writeFileSync(path, `${JSON.stringify(bundle, null, 2)}\n`, { mode: 0o600 });
  return { address: wallet.address, bundle: path, scope, env, names, run_id: runId };
}
