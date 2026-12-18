// Full .env file retirement (import + ancestor dedupe + verify + unlink) and disaster-recovery export.
import { existsSync, mkdirSync, readFileSync, renameSync, unlinkSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { valueFingerprint } from "./crypto.ts";
import { cleanDotenvLabel, parseDotenv } from "./dotenv.mjs";
import { resolveScope } from "./resolve.mjs";
import {
  envFilePath,
  normalizeKeyEntry,
  readScopeEnv,
  scopeDirPath,
  writeSchemaProjection,
  writeScopeEnv,
  writeScopeMeta,
} from "./store.mjs";

const MOVED_MARKER_RE = /^#\s*([A-Za-z_][A-Za-z0-9_]*)\s+moved to drm3-vault\b/gm;

function ensureScopeHierarchy(storeDir, scope) {
  const parts = scope.split("/");
  for (let i = 1; i <= parts.length; i++) {
    const anc = parts.slice(0, i).join("/");
    if (!existsSync(join(scopeDirPath(storeDir, anc), "scope.json"))) {
      writeScopeMeta(storeDir, anc, "");
    }
  }
}

function loadAncestorValues(storeDir, scope, env, identity) {
  const map = new Map();
  if (!scope.includes("/")) return map;
  const parentScope = scope.slice(0, scope.lastIndexOf("/"));
  try {
    const res = resolveScope({ storeDir, scope: parentScope, env, identity, caller: "human" });
    for (const item of res.keys) map.set(item.name, { value: item.value, fromScope: item.definedAt });
  } catch {}
  return map;
}

function retireDrainedStub({ storeDir, scope, env, dotenvPath, identity, raw, label }) {
  const markers = [...raw.matchAll(MOVED_MARKER_RE)].map((m) => m[1]);
  if (!markers.length) throw new Error(`dotenv_has_no_keys_or_markers: ${label}`);
  const resolved = resolveScope({ storeDir, scope, env, identity, caller: "human" });
  const vaultMap = new Map(resolved.keys.map((k) => [k.name, k]));
  for (const keyName of markers) {
    const found = vaultMap.get(keyName);
    if (!found || !found.value) throw new Error(`retire_drained_unverified: ${keyName}`);
  }
  unlinkSync(dotenvPath);
  return {
    ok: true,
    retiredFile: label,
    scope,
    env,
    count: 0,
    drainedStubRemoved: true,
    verifiedMarkers: [...new Set(markers)].sort(),
  };
}

function retireEmptyFile({ storeDir, scope, env, dotenvPath, identity, raw, label }) {
  const bad = raw.split(/\r?\n/).find((line) => !/^\s*(?:#.*)?$/.test(line));
  if (bad !== undefined) throw new Error(`dotenv_unrecognized_nonempty_lines: ${label}`);
  ensureScopeHierarchy(storeDir, scope);
  writeSchemaProjection(storeDir, identity);
  unlinkSync(dotenvPath);
  return { ok: true, retiredFile: label, scope, env, count: 0, emptyFileRemoved: true };
}

/**
 * Retire an entire plaintext .env file into an encrypted vault scope:
 * deduplicates identical ancestor keys by default, verifies byte-for-byte
 * round-trip resolution for every key, and unlinks the .env file from disk.
 */
export function retireDotenv({
  storeDir,
  scope,
  env,
  dotenvPath,
  identity,
  defaultCaller = "agent-ok",
  defaultTier = "read",
  owner = "",
  issuer = "",
  originLabel = "",
  keyMeta = {},
  allowDrained = false,
  allowEmpty = false,
  dedupeInherited = true,
}) {
  const raw = readFileSync(dotenvPath, "utf8");
  const parsed = parseDotenv(raw);
  const label = cleanDotenvLabel(dotenvPath, originLabel);
  const keyNames = Object.keys(parsed);

  if (!keyNames.length) {
    if (allowEmpty) return retireEmptyFile({ storeDir, scope, env, dotenvPath, identity, raw, label });
    if (allowDrained) return retireDrainedStub({ storeDir, scope, env, dotenvPath, identity, raw, label });
    throw new Error(`dotenv_has_no_keys: ${label}`);
  }

  ensureScopeHierarchy(storeDir, scope);
  const stamp = new Date().toISOString();
  const existing = readScopeEnv(storeDir, scope, env, identity) || { scope_note: "", keys: {} };
  const nextKeys = { ...(existing.keys || {}) };
  const ancestorMap = dedupeInherited ? loadAncestorValues(storeDir, scope, env, identity) : new Map();
  const storedNames = [];
  const dedupedInherited = [];

  for (const [k, secretValue] of Object.entries(parsed)) {
    const anc = ancestorMap.get(k);
    if (dedupeInherited && !(k in nextKeys) && anc && anc.value === secretValue) {
      dedupedInherited.push({ name: k, fingerprint: valueFingerprint(k, secretValue), inheritedFrom: anc.fromScope });
      continue;
    }
    const prev = nextKeys[k] || null;
    const perKey = keyMeta[k] || {};
    const fp = valueFingerprint(k, secretValue);
    const origin_source =
      perKey.origin_source || prev?.origin_source || `Migrated from ${label} on ${stamp.slice(0, 10)} (full .env retired)`;
    const history = [
      ...(prev?.history || []),
      { at: stamp, action: "migrated", fingerprint: fp, summary: `Retired full file ${label}` },
    ];
    nextKeys[k] = normalizeKeyEntry(
      {
        value: secretValue,
        caller: perKey.caller ?? prev?.caller ?? defaultCaller,
        tier: perKey.tier ?? prev?.tier ?? defaultTier,
        owner: perKey.owner ?? (owner || prev?.owner || ""),
        issuer: perKey.issuer ?? (issuer || prev?.issuer || ""),
        desc: perKey.desc ?? prev?.desc ?? "",
        note: perKey.note ?? prev?.note ?? "",
        shape: perKey.shape ?? prev?.shape ?? "",
        egress: perKey.egress ?? prev?.egress,
        origin_source,
        history,
      },
      prev,
      stamp,
    );
    storedNames.push(k);
  }

  if (Object.keys(nextKeys).length > 0 || existsSync(envFilePath(storeDir, scope, env))) {
    writeScopeEnv(storeDir, scope, env, { scope_note: existing.scope_note || "", keys: nextKeys });
  }
  writeSchemaProjection(storeDir, identity);

  // Pre-unlink gate: prove every single key resolves byte-for-byte before deleting disk .env.
  const verified = resolveScope({ storeDir, scope, env, identity, caller: "human" });
  const vaultMap = new Map(verified.keys.map((item) => [item.name, item.value]));
  for (const [k, secretValue] of Object.entries(parsed)) {
    if (vaultMap.get(k) !== secretValue) {
      throw new Error(`retire_verification_failed: ${k}`);
    }
  }

  unlinkSync(dotenvPath);
  return {
    ok: true,
    retiredFile: label,
    scope,
    env,
    count: keyNames.length,
    storedCount: storedNames.length,
    dedupedInherited,
    keys: storedNames.sort().map((k) => ({
      name: k,
      fingerprint: valueFingerprint(k, parsed[k]),
      caller: nextKeys[k].caller,
      tier: nextKeys[k].tier,
    })),
  };
}

/** Reconstruct a mode-0600 .env file from an encrypted vault scope (disaster-recovery rollback). */
export function exportDotenv({ storeDir, scope, env, dotenvPath, identity, includeInherited = false, overwrite = false }) {
  if (existsSync(dotenvPath) && !overwrite) {
    throw new Error(`dotenv_already_exists: ${dotenvPath} (pass --overwrite)`);
  }
  const resolved = resolveScope({ storeDir, scope, env, identity, caller: "human" });
  const entries = resolved.keys
    .filter((k) => includeInherited || k.origin.type !== "inherited")
    .sort((a, b) => a.name.localeCompare(b.name));
  const lines = [
    `# Exported from drm3-vault (${scope}:${env}) on ${new Date().toISOString().slice(0, 10)}`,
    ...entries.map((k) => {
      const formatted = /^[A-Za-z0-9_./:@-]+$/.test(k.value) ? k.value : JSON.stringify(k.value);
      return `${k.name}=${formatted}`;
    }),
  ];
  mkdirSync(dirname(dotenvPath), { recursive: true });
  const tmpPath = `${dotenvPath}.vk-tmp-${process.pid}`;
  writeFileSync(tmpPath, lines.join("\n") + "\n", { encoding: "utf8", mode: 0o600 });
  renameSync(tmpPath, dotenvPath);
  return { ok: true, scope, env, count: entries.length, keys: entries.map((k) => k.name) };
}
