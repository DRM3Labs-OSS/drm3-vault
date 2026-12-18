// Rung 1/2 incremental migration helpers: parseDotenv, importDotenv, diffDotenv, moveDotenvKey, restoreDotenvKey.
import { readFileSync, renameSync, writeFileSync } from "node:fs";
import { basename, dirname } from "node:path";
import { valueFingerprint } from "./crypto.ts";
import { resolveScope } from "./resolve.mjs";
import { normalizeKeyEntry, readScopeEnv, writeSchemaProjection, writeScopeEnv } from "./store.mjs";

export function cleanDotenvLabel(dotenvPath, explicitLabel) {
  if (explicitLabel) return explicitLabel;
  const parent = basename(dirname(dotenvPath));
  const file = basename(dotenvPath);
  return parent && parent !== "." && parent !== "/" ? `${parent}/${file}` : file;
}

/** Parse KEY=value lines from a .env or .dev.vars file (never logs or prints values). */
export function parseDotenv(text) {
  const out = {};
  for (const raw of String(text).split(/\r?\n/)) {
    const m = raw.match(/^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$/);
    if (!m) continue;
    let v = m[2].trim();
    const q = v[0];
    if ((q === '"' || q === "'") && v.lastIndexOf(q) > 0) {
      v = v.slice(1, v.lastIndexOf(q));
    } else {
      v = v.replace(/\s+#.*$/, "");
    }
    out[m[1]] = v;
  }
  return out;
}

/** Import one .env / .dev.vars file into (scope, env) without printing or returning any secret values. */
export function importDotenv({
  storeDir,
  scope,
  env,
  dotenvPath,
  identity,
  defaultCaller = "human",
  defaultTier = "read",
  originLabel = "",
  dryRun = false,
}) {
  const parsed = parseDotenv(readFileSync(dotenvPath, "utf8"));
  const existing = readScopeEnv(storeDir, scope, env, identity) || { scope_note: "", keys: {} };
  const nextKeys = { ...(existing.keys || {}) };
  const stamp = new Date().toISOString();
  const label = cleanDotenvLabel(dotenvPath, originLabel);

  for (const [k, value] of Object.entries(parsed)) {
    const prev = nextKeys[k] || null;
    const fp = valueFingerprint(k, value);
    const origin_source = prev?.origin_source || `Migrated from ${label} on ${stamp.slice(0, 10)}`;
    const history = [...(prev?.history || []), { at: stamp, action: "migrated", fingerprint: fp, summary: `Imported from ${label}` }];
    nextKeys[k] = normalizeKeyEntry(
      {
        value,
        caller: prev?.caller ?? defaultCaller,
        tier: prev?.tier ?? defaultTier,
        origin_source,
        history,
      },
      prev,
      stamp,
    );
  }

  if (!dryRun) {
    writeScopeEnv(storeDir, scope, env, { scope_note: existing.scope_note || "", keys: nextKeys });
    writeSchemaProjection(storeDir, identity);
  }

  return { scope, env, dryRun, count: Object.keys(parsed).length, keys: Object.keys(parsed).sort() };
}

/** Compare a local .env file against the resolved vault scope for (scope, env). Keys only — never values. */
export function diffDotenv({ storeDir, scope, env, dotenvPath, identity }) {
  const parsed = parseDotenv(readFileSync(dotenvPath, "utf8"));
  const resolved = resolveScope({ storeDir, scope, env, identity, caller: "human" });
  const vaultMap = new Map(resolved.keys.map((k) => [k.name, k.value]));

  const matching = [];
  const mismatchedValue = [];
  const onlyInDotenv = [];
  const onlyInVault = [];

  for (const [k, v] of Object.entries(parsed)) {
    if (!vaultMap.has(k)) onlyInDotenv.push(k);
    else if (vaultMap.get(k) === v) matching.push(k);
    else mismatchedValue.push(k);
  }
  for (const k of vaultMap.keys()) {
    if (!(k in parsed)) onlyInVault.push(k);
  }

  return {
    ok: mismatchedValue.length === 0 && onlyInDotenv.length === 0 && onlyInVault.length === 0,
    matching: matching.sort(),
    mismatchedValue: mismatchedValue.sort(),
    onlyInDotenv: onlyInDotenv.sort(),
    onlyInVault: onlyInVault.sort(),
  };
}

/**
 * Surgically migrate one KEY out of a plaintext .env file into an encrypted vault scope,
 * verify round-trip decryption matches byte-for-byte, and atomically replace the .env line
 * with a moved-marker comment. Never logs or returns secret values.
 */
export function moveDotenvKey({ storeDir, scope, env, dotenvPath, key, identity, meta = {} }) {
  const raw = readFileSync(dotenvPath, "utf8");
  const parsed = parseDotenv(raw);
  if (!(key in parsed) || parsed[key] === undefined) {
    throw new Error(`key_not_in_dotenv: ${key}`);
  }
  const secretValue = parsed[key];
  const existing = readScopeEnv(storeDir, scope, env, identity) || { scope_note: "", keys: {} };
  const nextKeys = { ...(existing.keys || {}) };
  const prev = nextKeys[key] || null;
  const stamp = new Date().toISOString();
  const label = cleanDotenvLabel(dotenvPath, meta.origin_label);
  const fp = valueFingerprint(key, secretValue);
  const origin_source = meta.origin_source || prev?.origin_source || `Migrated from ${label} on ${stamp.slice(0, 10)}`;
  const history = [...(prev?.history || []), { at: stamp, action: "migrated", fingerprint: fp, summary: meta.origin_source || `Moved from ${label}` }];

  nextKeys[key] = normalizeKeyEntry({ value: secretValue, ...meta, origin_source, history }, prev, stamp);

  writeScopeEnv(storeDir, scope, env, { scope_note: existing.scope_note || "", keys: nextKeys });
  writeSchemaProjection(storeDir, identity);

  const verified = resolveScope({ storeDir, scope, env, identity, caller: "human" });
  const found = verified.keys.find((k) => k.name === key);
  if (!found || found.value !== secretValue) {
    throw new Error(`move_verification_failed: ${key}`);
  }

  const keyLineRe = new RegExp(`^\\s*(?:export\\s+)?${key}\\s*=`);
  const marker = `# ${key} moved to drm3-vault (${scope}:${env}) on ${stamp.slice(0, 10)}`;
  let replaced = false;
  const outLines = [];
  for (const line of raw.split(/\r?\n/)) {
    if (keyLineRe.test(line)) {
      if (!replaced) {
        outLines.push(marker);
        replaced = true;
      }
    } else {
      outLines.push(line);
    }
  }
  const eol = raw.includes("\r\n") ? "\r\n" : "\n";
  const tmpPath = `${dotenvPath}.vk-tmp-${process.pid}`;
  writeFileSync(tmpPath, outLines.join(eol), { encoding: "utf8", mode: 0o600 });
  renameSync(tmpPath, dotenvPath);

  return { ok: true, key, scope, env, fingerprint: fp };
}

/** Restore one KEY from the encrypted vault back into a .env file (rollback escape hatch). */
export function restoreDotenvKey({ storeDir, scope, env, dotenvPath, key, identity }) {
  const resolved = resolveScope({ storeDir, scope, env, identity, caller: "human" });
  const found = resolved.keys.find((k) => k.name === key);
  if (!found) throw new Error(`key_not_in_vault: ${key} in ${scope}:${env}`);

  const raw = readFileSync(dotenvPath, "utf8");
  const formattedVal = /^[A-Za-z0-9_./:@-]+$/.test(found.value) ? found.value : JSON.stringify(found.value);
  const restoredLine = `${key}=${formattedVal}`;
  const markerRe = new RegExp(`^#\\s*${key}\\s+moved to drm3-vault\\b`);
  const eol = raw.includes("\r\n") ? "\r\n" : "\n";
  const lines = raw.split(/\r?\n/);
  let replaced = false;
  const outLines = lines.map((line) => {
    if (!replaced && markerRe.test(line)) {
      replaced = true;
      return restoredLine;
    }
    return line;
  });
  if (!replaced) {
    if (outLines.length && outLines[outLines.length - 1] === "") outLines.splice(outLines.length - 1, 0, restoredLine);
    else outLines.push(restoredLine);
  }
  const tmpPath = `${dotenvPath}.vk-tmp-${process.pid}`;
  writeFileSync(tmpPath, outLines.join(eol), { encoding: "utf8", mode: 0o600 });
  renameSync(tmpPath, dotenvPath);

  return { ok: true, key, scope, env };
}
