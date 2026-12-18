// Scope inheritance resolver, authoritative encrypted policy enforcement, verification, and reverse lookup.
import { existsSync, readFileSync } from "node:fs";
import { valueFingerprint } from "./crypto.ts";
import {
  assertValidScope,
  envFilePath,
  listScopes,
  readSchemaProjection,
  readScopeEnv,
  readScopeMeta,
  readVaultMeta,
  validateKeyEntry,
  buildSchemaProjection,
} from "./store.ts";

export function ancestorChain(scope) {
  assertValidScope(scope);
  const parts = scope.split("/");
  const chain = [];
  for (let i = 1; i <= parts.length; i++) {
    chain.push(parts.slice(0, i).join("/"));
  }
  return chain;
}

export function expiryStatus(expiresAt, now = new Date()) {
  if (!expiresAt) return null;
  const expMs = Date.parse(expiresAt);
  if (Number.isNaN(expMs)) return null;
  const diffDays = (expMs - now.getTime()) / 86_400_000;
  if (diffDays <= 0) return "expired";
  if (diffDays <= 14) return "expiring_soon";
  return "ok";
}

export function syncStatus(keyName, entry) {
  const pushed = entry.pushed || {};
  const targets = Object.entries(pushed);
  if (!targets.length) return [];
  const fp = valueFingerprint(keyName, entry.value);
  return targets.map(([target, info]) => ({
    target,
    status: info?.hmac === fp ? "synced" : "drifted",
    at: info?.at || null,
  }));
}

/**
 * Resolve a scope+env for a given caller (`human` or `agent`), enforcing policy strictly
 * from the decrypted ciphertext (never trusting plaintext schema.json).
 */
export function resolveScope({
  storeDir,
  scope,
  env,
  identity,
  caller = "human",
  touchIdApproved = false,
  now = new Date(),
}) {
  const chain = ancestorChain(scope);
  const schema = readSchemaProjection(storeDir);
  const merged = new Map();
  const withheld = [];
  const lockedAncestors = [];
  let targetNote = "";

  for (const anc of chain) {
    const p = envFilePath(storeDir, anc, env);
    if (!existsSync(p)) continue;

    let payload: { scope_note?: string; keys?: Record<string, Record<string, unknown>> } | null = null;
    try {
      payload = readScopeEnv(storeDir, anc, env, identity);
    } catch (err) {
      if (String(err?.message || "").startsWith("not_authorized_recipient:")) {
        lockedAncestors.push(anc);
        const schemaKeys = schema.scopes?.[anc]?.keys || {};
        for (const [k, meta] of Object.entries(schemaKeys)) {
          if (meta.envs_present?.includes(env)) {
            withheld.push({ name: k, fromScope: anc, reason: "encrypted_above_subtree", caller: meta.caller, tier: meta.tier });
          }
        }
        continue;
      }
      throw err;
    }

    if (anc === scope) targetNote = payload.scope_note || "";

    for (const [name, entry] of Object.entries(payload.keys || {})) {
      const prev = merged.get(name);
      const inheritedDesc = entry.desc || prev?.desc || "";
      const inheritedShape = entry.shape || prev?.shape || "";
      const origin = prev
        ? { type: "override", fromScope: anc, overridesScope: prev.definedAt }
        : { type: anc === scope ? "local" : "inherited", fromScope: anc };

      merged.set(name, {
        name,
        ...entry,
        desc: inheritedDesc,
        shape: inheritedShape,
        definedAt: anc,
        origin,
      });
    }
  }

  const targetMeta = readScopeMeta(storeDir, scope);
  const resolved = [];
  for (const item of merged.values()) {
    if (caller === "agent") {
      if (item.tier === "root-crypto" || item.caller !== "agent-ok") {
        withheld.push({ name: item.name, fromScope: item.definedAt, reason: "human_only", caller: item.caller, tier: item.tier });
        continue;
      }
      if (item.tier === "spend" && !touchIdApproved) {
        withheld.push({ name: item.name, fromScope: item.definedAt, reason: "spend_requires_touch_id", caller: item.caller, tier: item.tier });
        continue;
      }
    }
    if (caller === "ci") {
      if (item.caller === "human" || item.tier === "spend" || item.tier === "root-crypto") {
        withheld.push({ name: item.name, fromScope: item.definedAt, reason: "ci_withheld", caller: item.caller, tier: item.tier });
        continue;
      }
    }
    resolved.push({
      ...item,
      expiry_status: expiryStatus(item.expires_at, now),
      sync: syncStatus(item.name, item),
    });
  }

  const targetLocked = lockedAncestors.includes(scope);
  return {
    scope,
    env,
    scopeDesc: targetMeta.desc || "",
    scopeNote: targetLocked ? "" : targetNote,
    targetLocked,
    lockedAncestors,
    keys: resolved,
    withheld,
  };
}

/** Build a reverse lookup of every KEY -> scopes where it is defined, overridden, or inherited. */
export function whereUsed({ storeDir, env, identity }) {
  const usage = {};
  for (const scope of listScopes(storeDir)) {
    const res = resolveScope({ storeDir, scope, env, identity, caller: "human" });
    for (const k of res.keys) {
      if (!usage[k.name]) usage[k.name] = [];
      usage[k.name].push({ scope, relation: k.origin.type, fromScope: k.origin.fromScope });
    }
  }
  return usage;
}

/** Verify cryptographic integrity, min_recipients, regex shapes, expiry, and schema.json parity. */
export function verifyStore(storeDir, identity, { now = new Date() } = {}) {
  const meta = readVaultMeta(storeDir);
  const minRec = meta.min_recipients ?? 2;
  const issues = [];
  const warnings = [];
  let envelopesChecked = 0;

  for (const scope of listScopes(storeDir)) {
    for (const env of meta.envs || []) {
      const p = envFilePath(storeDir, scope, env);
      if (!existsSync(p)) continue;
      envelopesChecked++;
      const rawEnv = JSON.parse(readFileSync(p, "utf8"));
      if ((rawEnv.recipients || []).length < minRec) {
        issues.push(`${scope}:${env} has fewer than ${minRec} recipients`);
      }
      const payload = readScopeEnv(storeDir, scope, env, identity);
      for (const [k, entry] of Object.entries(payload.keys || {})) {
        try {
          validateKeyEntry(k, entry);
        } catch (err) {
          issues.push(`${scope}:${env} ${err.message}`);
        }
        const exp = expiryStatus(entry.expires_at, now);
        if (exp === "expired" || exp === "expiring_soon") {
          warnings.push(`${scope}:${env} ${k} is ${exp} (${entry.expires_at})`);
        }
      }
    }
  }

  const expectedSchema = JSON.stringify(buildSchemaProjection(storeDir, identity));
  const actualSchema = JSON.stringify(readSchemaProjection(storeDir));
  if (expectedSchema !== actualSchema) {
    issues.push("schema_tampered: schema.json does not match decrypted store policy");
  }

  return { ok: issues.length === 0, envelopesChecked, issues, warnings };
}
