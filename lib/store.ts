// Encrypted scope-tree store management + read-only plaintext schema.json projection.
import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { decryptEnvelope, encryptEnvelope } from "./crypto.ts";
import { parseEgressRule } from "./egress.ts";

export const STORE_FORMAT = "drm3-vault-store/v1";
export const CALLER_VALUES = new Set(["agent-ok", "human", "ci"]);
export const TIER_VALUES = new Set(["read", "write", "deploy", "spend", "root-crypto"]);
const SCOPE_RE = /^[a-z0-9_-]+(?:\/[a-z0-9_-]+)*$/;
const ENV_RE = /^[a-z0-9_-]+$/;
const KEY_RE = /^[A-Z_][A-Z0-9_]*$/;

export function assertValidScope(scope) {
  if (typeof scope !== "string" || !SCOPE_RE.test(scope)) {
    throw new Error(`invalid_scope: ${scope}`);
  }
}

export function assertValidEnv(env) {
  if (typeof env !== "string" || !ENV_RE.test(env)) {
    throw new Error(`invalid_env: ${env}`);
  }
}

export function assertValidKeyName(name) {
  if (typeof name !== "string" || !KEY_RE.test(name)) {
    throw new Error(`invalid_key_name: ${name}`);
  }
}

export function readVaultMeta(storeDir) {
  const metaPath = join(resolve(storeDir), "vault.json");
  if (!existsSync(metaPath)) throw new Error(`vault_not_found: ${storeDir}`);
  const meta = JSON.parse(readFileSync(metaPath, "utf8"));
  if (meta.format !== STORE_FORMAT) throw new Error(`unsupported_vault_format: ${meta.format}`);
  return meta;
}

export function writeVaultMeta(storeDir, meta) {
  mkdirSync(resolve(storeDir), { recursive: true });
  writeFileSync(join(resolve(storeDir), "vault.json"), JSON.stringify(meta, null, 2) + "\n", "utf8");
}

/** Determine whether a recipient's rules grant decryption access to (scope, env). */
export function recipientCovers(recipient, scope, env) {
  assertValidScope(scope);
  assertValidEnv(env);
  for (const rule of recipient.rules || []) {
    const prefixMatch =
      rule.prefix === "*" || scope === rule.prefix || scope.startsWith(`${rule.prefix}/`);
    const envMatch = Array.isArray(rule.envs) && (rule.envs.includes("*") || rule.envs.includes(env));
    if (prefixMatch && envMatch) return true;
  }
  return false;
}

export function recipientsFor(meta, scope, env) {
  return (meta.recipients || []).filter((r) => recipientCovers(r, scope, env));
}

export function scopeDirPath(storeDir, scope) {
  assertValidScope(scope);
  return join(resolve(storeDir), "scopes", ...scope.split("/"));
}

export function listScopes(storeDir) {
  const base = join(resolve(storeDir), "scopes");
  if (!existsSync(base)) return [];
  const out = [];
  function walk(dir, parts) {
    if (existsSync(join(dir, "scope.json"))) {
      out.push(parts.join("/"));
    }
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      if (entry.isDirectory()) walk(join(dir, entry.name), [...parts, entry.name]);
    }
  }
  walk(base, []);
  return out.sort();
}

export function readScopeMeta(storeDir, scope) {
  const p = join(scopeDirPath(storeDir, scope), "scope.json");
  if (!existsSync(p)) return { scope, desc: "" };
  return JSON.parse(readFileSync(p, "utf8"));
}

export function writeScopeMeta(storeDir, scope, desc = "") {
  assertValidScope(scope);
  const dir = scopeDirPath(storeDir, scope);
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, "scope.json"), JSON.stringify({ scope, desc }, null, 2) + "\n", "utf8");
}

export function envFilePath(storeDir, scope, env) {
  assertValidEnv(env);
  return join(scopeDirPath(storeDir, scope), `${env}.vk.json`);
}

export function readScopeEnv(storeDir, scope, env, identity) {
  const p = envFilePath(storeDir, scope, env);
  if (!existsSync(p)) return null;
  const envelope = JSON.parse(readFileSync(p, "utf8"));
  return decryptEnvelope(envelope, identity, scope, env);
}

export function validateKeyEntry(name, entry) {
  assertValidKeyName(name);
  if (!CALLER_VALUES.has(entry.caller)) {
    throw new Error(`invalid_caller: ${name} caller=${entry.caller}`);
  }
  if (!TIER_VALUES.has(entry.tier)) {
    throw new Error(`invalid_tier: ${name} tier=${entry.tier}`);
  }
  if (entry.egress !== undefined && !Array.isArray(entry.egress)) {
    throw new Error(`invalid_egress: ${name} egress must be an array`);
  }
  for (const host of entry.egress || []) parseEgressRule(host);
  if (entry.shape) {
    const re = new RegExp(entry.shape);
    if (!re.test(String(entry.value ?? ""))) {
      throw new Error(`shape_mismatch: ${name} does not match /${entry.shape}/`);
    }
  }
}

export function writeScopeEnv(storeDir, scope, env, payload) {
  const meta = readVaultMeta(storeDir);
  const recs = recipientsFor(meta, scope, env);
  const minRec = meta.min_recipients ?? 2;
  if (recs.length < minRec) {
    throw new Error(`insufficient_recipients: ${scope}:${env} has ${recs.length}, requires ${minRec}`);
  }
  for (const [name, entry] of Object.entries(payload.keys || {})) {
    validateKeyEntry(name, entry);
  }
  const dir = scopeDirPath(storeDir, scope);
  mkdirSync(dir, { recursive: true });
  if (!existsSync(join(dir, "scope.json"))) {
    writeScopeMeta(storeDir, scope, "");
  }
  const body = {
    scope,
    env,
    scope_note: payload.scope_note || "",
    keys: payload.keys || {},
  };
  const envelope = encryptEnvelope(body, recs, { scope, env, minRecipients: minRec });
  writeFileSync(envFilePath(storeDir, scope, env), JSON.stringify(envelope, null, 2) + "\n", {
    encoding: "utf8",
    mode: 0o600,
  });
}

/** Normalize a key entry with safe defaults. */
export function normalizeKeyEntry(input, prev = null, nowIso = new Date().toISOString()) {
  const value = input.value !== undefined ? String(input.value) : prev?.value;
  if (value === undefined) throw new Error("missing_secret_value");
  return {
    value,
    desc: input.desc !== undefined ? String(input.desc) : (prev?.desc ?? ""),
    shape: input.shape !== undefined ? String(input.shape) : (prev?.shape ?? ""),
    caller: input.caller ?? prev?.caller ?? "human",
    tier: input.tier ?? prev?.tier ?? "read",
    egress: Array.isArray(input.egress) ? input.egress : (prev?.egress ?? []),
    note: input.note !== undefined ? String(input.note) : (prev?.note ?? ""),
    override_note: input.override_note !== undefined ? String(input.override_note) : (prev?.override_note ?? ""),
    owner: input.owner !== undefined ? String(input.owner) : (prev?.owner ?? ""),
    origin_source: input.origin_source !== undefined ? String(input.origin_source) : (prev?.origin_source ?? ""),
    issuer: input.issuer !== undefined ? String(input.issuer) : (prev?.issuer ?? ""),
    expires_at: input.expires_at !== undefined ? (input.expires_at || null) : (prev?.expires_at ?? null),
    updated_at: nowIso,
    pushed: input.pushed ?? prev?.pushed ?? {},
    history: Array.isArray(input.history) ? input.history : (Array.isArray(prev?.history) ? prev.history : []),
    ...((input.prior_values ?? prev?.prior_values) ? { prior_values: input.prior_values ?? prev.prior_values } : {}), // values a recovery replaced: encrypted only, never shown
  };
}

/** Build the read-only public schema.json projection (zero secret values, zero private notes). */
export function buildSchemaProjection(storeDir, identity) {
  const meta = readVaultMeta(storeDir);
  const scopes = {};
  for (const scope of listScopes(storeDir)) {
    const sMeta = readScopeMeta(storeDir, scope);
    const keys = {};
    for (const env of meta.envs || []) {
      const payload = readScopeEnv(storeDir, scope, env, identity);
      if (!payload) continue;
      for (const [k, v] of Object.entries(payload.keys || {})) {
        const cur = keys[k] || { desc: v.desc, shape: v.shape, caller: v.caller, tier: v.tier, egress: v.egress, envs_present: [] };
        if (!cur.envs_present.includes(env)) cur.envs_present.push(env);
        keys[k] = {
          desc: v.desc || cur.desc,
          shape: v.shape || cur.shape,
          caller: v.caller,
          tier: v.tier,
          egress: v.egress || [],
          envs_present: cur.envs_present,
        };
      }
    }
    scopes[scope] = { desc: sMeta.desc || "", keys };
  }
  return { format: "drm3-vault-schema/v1", scopes };
}

export function writeSchemaProjection(storeDir, identity) {
  const schema = buildSchemaProjection(storeDir, identity);
  writeFileSync(join(resolve(storeDir), "schema.json"), JSON.stringify(schema, null, 2) + "\n", "utf8");
  return schema;
}

export function readSchemaProjection(storeDir) {
  const p = join(resolve(storeDir), "schema.json");
  if (!existsSync(p)) return { format: "drm3-vault-schema/v1", scopes: {} };
  return JSON.parse(readFileSync(p, "utf8"));
}
