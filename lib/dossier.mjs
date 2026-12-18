// Zero-leak key dossiers (`inspectKey`), in-place metadata updates (`updateKeyMeta`), rotation (`rotateKeyValue`), and `unsetKey`.
import { unlinkSync } from "node:fs";
import { valueFingerprint } from "./crypto.ts";
import { resolveScope, whereUsed } from "./resolve.mjs";
import {
  envFilePath,
  listScopes,
  normalizeKeyEntry,
  readScopeEnv,
  writeSchemaProjection,
  writeScopeEnv,
} from "./store.mjs";

/**
 * Inspect full provenance, owner, issuer, policy, sync/expiry status, scope usage, and history
 * for one key or all keys in `env`. NEVER returns secret `value` bytes.
 */
export function inspectKey({ storeDir, key = null, env = "prod", identity, includeNotes = false }) {
  const usage = whereUsed({ storeDir, env, identity });
  const dossiers = [];

  for (const scope of listScopes(storeDir)) {
    const resolved = resolveScope({ storeDir, scope, env, identity, caller: "human" });
    for (const k of resolved.keys) {
      if (key && k.name !== key) continue;
      if (k.origin.type !== "local" && k.origin.type !== "override") continue;

      dossiers.push({
        key: k.name,
        defined_in: `${scope}:${env}`,
        relation: k.origin.type,
        overrides_scope: k.origin.overridesScope || null,
        fingerprint: valueFingerprint(k.name, k.value),
        owner: k.owner || "",
        origin_source: k.origin_source || "",
        issuer: k.issuer || "",
        desc: k.desc || "",
        shape: k.shape || "",
        policy: { caller: k.caller, tier: k.tier, egress: k.egress || [] },
        expires_at: k.expires_at || null,
        expiry_status: k.expiry_status,
        sync: k.sync || [],
        used_in_scopes: usage[k.name] || [],
        history: k.history || [],
        ...(includeNotes ? { note: k.note || "", override_note: k.override_note || "" } : {}),
      });
    }
  }

  return dossiers;
}

/** Update a key's ownership, provenance, policy, or notes in place without re-entering its secret value. */
export function updateKeyMeta({ storeDir, scope, env, key, identity, patch = {}, summary = "Metadata updated" }) {
  const existing = readScopeEnv(storeDir, scope, env, identity);
  if (!existing || !(key in (existing.keys || {}))) {
    throw new Error(`key_not_defined_in_scope: ${key} in ${scope}:${env}`);
  }
  const prev = existing.keys[key];
  const nowIso = new Date().toISOString();
  const fp = valueFingerprint(key, prev.value);
  const nextHistory = [...(prev.history || []), { at: nowIso, action: "meta_updated", fingerprint: fp, summary }];
  const nextKeys = { ...existing.keys };

  nextKeys[key] = normalizeKeyEntry(
    { ...patch, value: prev.value, history: nextHistory },
    prev,
    nowIso,
  );

  writeScopeEnv(storeDir, scope, env, { scope_note: existing.scope_note || "", keys: nextKeys });
  writeSchemaProjection(storeDir, identity);

  return { ok: true, key, scope, env, fingerprint: fp };
}

/** Rotate a key's secret value, validate shape, log fingerprint transition in history[], and re-encrypt. */
export function rotateKeyValue({ storeDir, scope, env, key, newValue, identity, reason = "Key rotated" }) {
  if (!newValue) throw new Error("new secret value is required on stdin");
  const existing = readScopeEnv(storeDir, scope, env, identity);
  if (!existing || !(key in (existing.keys || {}))) {
    throw new Error(`key_not_defined_in_scope: ${key} in ${scope}:${env}`);
  }
  const prev = existing.keys[key];
  const nowIso = new Date().toISOString();
  const prevFp = valueFingerprint(key, prev.value);
  const nextFp = valueFingerprint(key, newValue);
  const nextHistory = [
    ...(prev.history || []),
    { at: nowIso, action: "rotated", prev_fingerprint: prevFp, fingerprint: nextFp, summary: reason },
  ];
  const nextKeys = { ...existing.keys };

  nextKeys[key] = normalizeKeyEntry(
    { value: newValue, history: nextHistory },
    prev,
    nowIso,
  );

  writeScopeEnv(storeDir, scope, env, { scope_note: existing.scope_note || "", keys: nextKeys });
  writeSchemaProjection(storeDir, identity);

  return { ok: true, key, scope, env, prev_fingerprint: prevFp, fingerprint: nextFp };
}

/** Drop a redundant local key from (scope, env) when an ancestor already supplies it (or force-delete). */
export function unsetKey({ storeDir, scope, env, key, identity, force = false }) {
  const existing = readScopeEnv(storeDir, scope, env, identity);
  if (!existing || !(key in (existing.keys || {}))) {
    throw new Error(`key_not_defined_in_scope: ${key} in ${scope}:${env}`);
  }
  let ancKey = null;
  if (scope.includes("/")) {
    const parentScope = scope.slice(0, scope.lastIndexOf("/"));
    const parentResolved = resolveScope({ storeDir, scope: parentScope, env, identity, caller: "human" });
    ancKey = parentResolved.keys.find((k) => k.name === key) || null;
  }
  if (!force) {
    if (!ancKey) throw new Error(`unset_requires_force: ${key} has no ancestor fallback above ${scope}:${env} (pass --force)`);
    if (ancKey.value !== existing.keys[key].value) {
      throw new Error(`unset_override_requires_force: ${key} in ${scope}:${env} differs from ${ancKey.definedAt} (pass --force)`);
    }
  }
  const nextKeys = { ...existing.keys };
  delete nextKeys[key];
  if (Object.keys(nextKeys).length === 0 && !existing.scope_note) {
    unlinkSync(envFilePath(storeDir, scope, env));
  } else {
    writeScopeEnv(storeDir, scope, env, { scope_note: existing.scope_note || "", keys: nextKeys });
  }
  writeSchemaProjection(storeDir, identity);
  return { ok: true, unset: key, scope, env, nowInheritedFrom: ancKey?.definedAt || null };
}
