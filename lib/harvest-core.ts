// The harvest Worker's own code: runs inside a one-off Cloudflare Worker version (types stripped at upload by
// lib/harvest.ts) and, unchanged, under Node for tests.
// It reads the secrets the version kept from the Worker, seals them with WebCrypto (X25519 + HKDF-SHA256 +
// AES-256-GCM) as a standard drm3-vault envelope to the vault's PUBLIC keys, and answers ciphertext only. It holds no
// private key, imports no Node module, and answers 404 to every request without the run's token or after its deadline.

export const HARVEST_FORMAT = "drm3-vault-harvest/v1";
export const ANSWER_FORMAT = "drm3-vault-harvest-answer/v1";
export const TOKEN_HEADER = "x-vault-harvest-token";
const ENVELOPE_FORMAT = "drm3-vault-envelope/v1";
const PUB_PREFIX = "vkpub1_";
const enc = new TextEncoder();

export function b64u(bytes: ArrayBuffer | Uint8Array): string {
  let s = "";
  const u = new Uint8Array(bytes);
  for (let i = 0; i < u.length; i++) s += String.fromCharCode(u[i]);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function unb64u(str: string): Uint8Array {
  const s = String(str).replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(s + "=".repeat((4 - (s.length % 4)) % 4));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export async function sha256Hex(text: string): Promise<string> {
  const d = new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(String(text))));
  return [...d].map((b) => b.toString(16).padStart(2, "0")).join("");
}

/** The envelope AAD, byte for byte as lib/crypto.ts makes it. */
export function envelopeAad(scope: string, env: string): Uint8Array {
  return enc.encode(JSON.stringify({ format: ENVELOPE_FORMAT, scope, env }));
}

/** The AAD env of a harvest bundle: never a scope file's own env, and bound to the Worker it came from. */
export const harvestEnv = (env: string, worker: string): string => `harvest:${env}:${worker}`;

async function aesGcm(keyBytes: Uint8Array, nonce: Uint8Array, aad: Uint8Array, plaintext: Uint8Array) {
  const key = await crypto.subtle.importKey("raw", keyBytes, { name: "AES-GCM" }, false, ["encrypt"]);
  const out = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: aad, tagLength: 128 }, key, plaintext));
  return { ct: out.subarray(0, out.length - 16), tag: out.subarray(out.length - 16) };
}

/** Seal `payload` to every recipient ({ id, pub: "vkpub1_..." }) as a drm3-vault-envelope/v1 bound to (scope, env). */
export interface Recipient {
  id: string;
  pub: string;
}

export async function sealEnvelopeWeb(payload: unknown, recipients: Recipient[], { scope, env, minRecipients = 2 }: { scope: string; env: string; minRecipients?: number }) {
  if (!scope || !env) throw new Error("scope and env are required for envelope AAD");
  if (!Array.isArray(recipients) || recipients.length < minRecipients) {
    throw new Error(`at least ${minRecipients} recipients required (got ${recipients?.length ?? 0})`);
  }
  const aad = envelopeAad(scope, env);
  const dek = crypto.getRandomValues(new Uint8Array(32));
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const body = await aesGcm(dek, nonce, aad, enc.encode(JSON.stringify(payload)));
  const stanzas = [];
  for (const r of recipients) {
    if (!r?.id || typeof r.pub !== "string" || !r.pub.startsWith(PUB_PREFIX)) throw new Error("each recipient needs id and a vkpub1_ key");
    const raw = unb64u(r.pub.slice(PUB_PREFIX.length));
    if (raw.length !== 32) throw new Error("invalid X25519 public key length");
    const recPub = await crypto.subtle.importKey("raw", raw, { name: "X25519" }, false, []);
    const eph = (await crypto.subtle.generateKey({ name: "X25519" }, true, ["deriveBits"])) as CryptoKeyPair;
    const ephRaw = new Uint8Array(await crypto.subtle.exportKey("raw", eph.publicKey));
    const shared = new Uint8Array(await crypto.subtle.deriveBits({ name: "X25519", public: recPub } as unknown as AlgorithmIdentifier, eph.privateKey, 256));
    const ikm = await crypto.subtle.importKey("raw", shared, "HKDF", false, ["deriveBits"]);
    const info = enc.encode(`drm3-vault-wrap/v1:${r.id}`);
    const wrapKey = new Uint8Array(await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: ephRaw, info }, ikm, 256));
    const wNonce = crypto.getRandomValues(new Uint8Array(12));
    const wrapped = await aesGcm(wrapKey, wNonce, aad, dek);
    shared.fill(0);
    wrapKey.fill(0);
    stanzas.push({ id: r.id, eph: b64u(ephRaw), nonce: b64u(wNonce), mk: b64u(wrapped.ct), tag: b64u(wrapped.tag) });
  }
  dek.fill(0);
  return { format: ENVELOPE_FORMAT, scope, env, recipients: stanzas, nonce: b64u(nonce), ciphertext: b64u(body.ct), tag: b64u(body.tag) };
}

/** Constant-time comparison of two hex digests without returning early on length mismatch. */
function sameHex(sent: unknown, held: unknown): boolean {
  if (typeof sent !== "string" || typeof held !== "string" || !sent || !held) return false;
  let diff = sent.length ^ held.length;
  for (let i = 0; i < sent.length; i++) {
    diff |= sent.charCodeAt(i) ^ held.charCodeAt(i % held.length);
  }
  return diff === 0;
}

const NOT_HERE = () => new Response(null, { status: 404, headers: { "cache-control": "no-store" } });

/**
 * The Worker's handler for one harvest run. cfg: { worker, scope, env, run_id, token_sha256, deadline_ms, names,
 * recipients, min_recipients, version_binding }. Secret bindings are read from `env` by name; a name the version does
 * not hold is reported missing, by name.
 */
export interface HarvestConfig {
  worker: string;
  scope: string;
  env: string;
  run_id: string;
  token_sha256: string;
  deadline_ms: number;
  names: string[];
  recipients: Recipient[];
  min_recipients?: number;
  version_binding: string;
}

export function makeHarvestHandler(cfg: HarvestConfig, now: () => number = () => Date.now()) {
  return {
    async fetch(request: Request, env: Record<string, any>): Promise<Response> {
      if (now() > cfg.deadline_ms) return NOT_HERE();
      const presented = request.headers.get(TOKEN_HEADER);
      if (!presented || !sameHex(await sha256Hex(presented), cfg.token_sha256)) return NOT_HERE();
      const secrets: Record<string, string> = {};
      const missing: string[] = [];
      for (const name of cfg.names) {
        if (typeof env?.[name] === "string") secrets[name] = env[name];
        else missing.push(name);
      }
      const versionId = env?.[cfg.version_binding]?.id || null;
      const payload = {
        format: HARVEST_FORMAT,
        worker: cfg.worker,
        scope: cfg.scope,
        env: cfg.env,
        run_id: cfg.run_id,
        version_id: versionId,
        harvested_at: new Date(now()).toISOString(),
        secrets,
      };
      const envelope = await sealEnvelopeWeb(payload, cfg.recipients, {
        scope: cfg.scope,
        env: harvestEnv(cfg.env, cfg.worker),
        minRecipients: cfg.min_recipients ?? 2,
      });
      const names = Object.keys(secrets);
      const answer = { format: ANSWER_FORMAT, run_id: cfg.run_id, version_id: versionId, count: names.length, names, missing, envelope };
      return new Response(JSON.stringify(answer), { status: 200, headers: { "content-type": "application/json", "cache-control": "no-store" } });
    },
  };
}
