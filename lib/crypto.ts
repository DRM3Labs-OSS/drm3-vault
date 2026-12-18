// X25519 + HKDF-SHA256 + AES-256-GCM multi-recipient envelope with scope+env AAD binding.
import {
  createCipheriv,
  createDecipheriv,
  createHmac,
  createPrivateKey,
  createPublicKey,
  diffieHellman,
  generateKeyPairSync,
  hkdfSync,
  randomBytes,
} from "node:crypto";

export const ENVELOPE_FORMAT = "drm3-vault-envelope/v1";
const SPKI_PREFIX = Buffer.from("302a300506032b656e032100", "hex");
const PKCS8_PREFIX = Buffer.from("302e020100300506032b656e04220420", "hex");
const PUB_PREFIX = "vkpub1_";
const SEC_PREFIX = "vksec1_";

/** Generate a fresh X25519 identity keypair. */
export function generateIdentity(id) {
  if (!id || typeof id !== "string") throw new Error("identity id is required");
  const { publicKey, privateKey } = generateKeyPairSync("x25519");
  const spki = publicKey.export({ type: "spki", format: "der" });
  const pkcs8 = privateKey.export({ type: "pkcs8", format: "der" });
  const rawPub = spki.subarray(SPKI_PREFIX.length);
  const rawSec = pkcs8.subarray(PKCS8_PREFIX.length);
  return {
    id,
    pub: PUB_PREFIX + rawPub.toString("base64url"),
    sec: SEC_PREFIX + rawSec.toString("base64url"),
  };
}

/** Decode a `vkpub1_...` public key string into a Node KeyObject. */
export function publicKeyFromEncoded(pubStr) {
  if (typeof pubStr !== "string" || !pubStr.startsWith(PUB_PREFIX)) {
    throw new Error("invalid public key prefix");
  }
  const raw = Buffer.from(pubStr.slice(PUB_PREFIX.length), "base64url");
  if (raw.length !== 32) throw new Error("invalid X25519 public key length");
  return createPublicKey({
    key: Buffer.concat([SPKI_PREFIX, raw]),
    format: "der",
    type: "spki",
  });
}

/** Decode a `vksec1_...` private key string into a Node KeyObject. */
export function privateKeyFromEncoded(secStr) {
  if (typeof secStr !== "string" || !secStr.startsWith(SEC_PREFIX)) {
    throw new Error("invalid private key prefix");
  }
  const raw = Buffer.from(secStr.slice(SEC_PREFIX.length), "base64url");
  if (raw.length !== 32) throw new Error("invalid X25519 private key length");
  return createPrivateKey({
    key: Buffer.concat([PKCS8_PREFIX, raw]),
    format: "der",
    type: "pkcs8",
  });
}

function makeAad(scope, env) {
  return Buffer.from(JSON.stringify({ format: ENVELOPE_FORMAT, scope, env }), "utf8");
}

/** Wrap a DEK to one recipient: a fresh ephemeral X25519 key, HKDF-SHA256, AES-256-GCM under the envelope AAD. */
function wrapDekFor(r, dek, aad) {
  const recPub = publicKeyFromEncoded(r.pub);
  const eph = generateKeyPairSync("x25519");
  const ephPubRaw = eph.publicKey.export({ type: "spki", format: "der" }).subarray(SPKI_PREFIX.length);
  const shared = diffieHellman({ privateKey: eph.privateKey, publicKey: recPub });
  const wrapKey = Buffer.from(hkdfSync("sha256", shared, ephPubRaw, Buffer.from(`drm3-vault-wrap/v1:${r.id}`, "utf8"), 32));
  try {
    const wNonce = randomBytes(12);
    const wCipher = createCipheriv("aes-256-gcm", wrapKey, wNonce);
    wCipher.setAAD(aad);
    const mk = Buffer.concat([wCipher.update(dek), wCipher.final()]);
    return { id: r.id, eph: ephPubRaw.toString("base64url"), nonce: wNonce.toString("base64url"), mk: mk.toString("base64url"), tag: wCipher.getAuthTag().toString("base64url") };
  } finally {
    shared.fill(0);
    wrapKey.fill(0);
  }
}

/** Encrypt JSON payload to >= minRecipients X25519 recipients, bound to (scope, env) AAD. */
export function encryptEnvelope(payload, recipients, { scope, env, minRecipients = 2 }) {
  if (!scope || !env) throw new Error("scope and env are required for envelope AAD");
  if (!Array.isArray(recipients) || recipients.length < minRecipients) {
    throw new Error(`at least ${minRecipients} recipients required (got ${recipients?.length ?? 0})`);
  }
  const seen = new Set();
  for (const r of recipients) {
    if (!r?.id || !r?.pub) throw new Error("each recipient needs id and pub");
    if (seen.has(r.id)) throw new Error(`duplicate recipient id: ${r.id}`);
    seen.add(r.id);
  }

  const aad = makeAad(scope, env);
  const dek = randomBytes(32);
  try {
    const nonce = randomBytes(12);
    const cipher = createCipheriv("aes-256-gcm", dek, nonce);
    cipher.setAAD(aad);
    const pt = Buffer.from(JSON.stringify(payload), "utf8");
    const ciphertext = Buffer.concat([cipher.update(pt), cipher.final()]);
    const tag = cipher.getAuthTag();

    const stanzas = recipients.map((r) => wrapDekFor(r, dek, aad));

    return {
      format: ENVELOPE_FORMAT,
      scope,
      env,
      recipients: stanzas,
      nonce: nonce.toString("base64url"),
      ciphertext: ciphertext.toString("base64url"),
      tag: tag.toString("base64url"),
    };
  } finally {
    dek.fill(0);
  }
}

function unwrapDek(stanza, privKey, aad) {
  const ephPubRaw = Buffer.from(stanza.eph, "base64url");
  if (ephPubRaw.length !== 32) throw new Error("invalid ephemeral public key");
  const ephPub = createPublicKey({
    key: Buffer.concat([SPKI_PREFIX, ephPubRaw]),
    format: "der",
    type: "spki",
  });
  const shared = diffieHellman({ privateKey: privKey, publicKey: ephPub });
  const wrapKey = Buffer.from(
    hkdfSync("sha256", shared, ephPubRaw, Buffer.from(`drm3-vault-wrap/v1:${stanza.id}`, "utf8"), 32),
  );
  try {
    const decipher = createDecipheriv("aes-256-gcm", wrapKey, Buffer.from(stanza.nonce, "base64url"));
    decipher.setAAD(aad);
    decipher.setAuthTag(Buffer.from(stanza.tag, "base64url"));
    return Buffer.concat([decipher.update(Buffer.from(stanza.mk, "base64url")), decipher.final()]);
  } finally {
    shared.fill(0);
    wrapKey.fill(0);
  }
}

/** Decrypt an envelope after verifying expected (scope, env) against envelope headers and AAD. */
export function decryptEnvelope(envelope, identity, expectedScope, expectedEnv) {
  if (!envelope || envelope.format !== ENVELOPE_FORMAT) {
    throw new Error("invalid envelope format");
  }
  if (envelope.scope !== expectedScope || envelope.env !== expectedEnv) {
    throw new Error(`envelope_scope_mismatch: expected ${expectedScope}:${expectedEnv}`);
  }
  if (!identity?.sec) throw new Error("identity secret key is required");

  const privKey = privateKeyFromEncoded(identity.sec);
  const aad = makeAad(expectedScope, expectedEnv);
  const candidates = identity.id
    ? (envelope.recipients || []).filter((s) => s.id === identity.id)
    : envelope.recipients || [];

  let dek = null;
  for (const stanza of candidates) {
    try {
      dek = unwrapDek(stanza, privKey, aad);
      break;
    } catch {
      // Try next candidate stanza or fail cleanly below
    }
  }
  if (!dek) {
    throw new Error(`not_authorized_recipient: ${identity.id || "identity"} cannot decrypt ${expectedScope}:${expectedEnv}`);
  }

  try {
    const decipher = createDecipheriv("aes-256-gcm", dek, Buffer.from(envelope.nonce, "base64url"));
    decipher.setAAD(aad);
    decipher.setAuthTag(Buffer.from(envelope.tag, "base64url"));
    const plaintext = Buffer.concat([
      decipher.update(Buffer.from(envelope.ciphertext, "base64url")),
      decipher.final(),
    ]);
    return JSON.parse(plaintext.toString("utf8"));
  } finally {
    dek.fill(0);
  }
}

/**
 * Seal an existing envelope to one more recipient without touching its ciphertext: open the DEK with `identity`, check
 * that it opens the ciphertext, and append a stanza for `recipient` ({ id, pub }). Already sealed to that id: unchanged.
 */
export function addEnvelopeRecipient(envelope, identity, recipient, expectedScope, expectedEnv) {
  if (!envelope || envelope.format !== ENVELOPE_FORMAT) throw new Error("invalid envelope format");
  if (envelope.scope !== expectedScope || envelope.env !== expectedEnv) throw new Error(`envelope_scope_mismatch: expected ${expectedScope}:${expectedEnv}`);
  if ((envelope.recipients || []).some((s) => s.id === recipient.id)) return { envelope, added: false };
  const aad = makeAad(expectedScope, expectedEnv);
  const own = (envelope.recipients || []).find((st) => st.id === identity.id);
  if (!own) throw new Error(`not_authorized_recipient: ${identity.id} cannot open ${expectedScope}:${expectedEnv}`);
  const dek = unwrapDek(own, privateKeyFromEncoded(identity.sec), aad);
  try {
    const decipher = createDecipheriv("aes-256-gcm", dek, Buffer.from(envelope.nonce, "base64url"));
    decipher.setAAD(aad);
    decipher.setAuthTag(Buffer.from(envelope.tag, "base64url"));
    decipher.update(Buffer.from(envelope.ciphertext, "base64url")).fill(0);
    decipher.final(); // throws when the DEK does not open this ciphertext: a stanza is never added to a broken file
    return { envelope: { ...envelope, recipients: [...envelope.recipients, wrapDekFor(recipient, dek, aad)] }, added: true };
  } finally {
    dek.fill(0);
  }
}

/** Non-reversible HMAC tag for checking whether a write-only remote target (e.g. CF Worker) is synced. */
export function valueFingerprint(keyName, value) {
  return createHmac("sha256", `drm3-vault-fp/v1:${keyName}`)
    .update(String(value))
    .digest("hex")
    .slice(0, 16);
}
