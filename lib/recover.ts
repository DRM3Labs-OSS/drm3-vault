// `vk recover`: open a harvest bundle with the owner's key and take its secrets into the scope. Human only: the CLI
// refuses an agent and asks Touch ID once before this module runs. For each secret the Worker held:
//   - not in the scope (nor above it): added;
//   - in the scope with another value: the Worker's value becomes current (it is what runs), the old value is kept
//     in the key's encrypted `prior_values` and its fingerprint in `history`;
//   - the same value: marked synced to the Worker (`pushed["cf:<worker>"]`).
// A secret inherited from a scope above with another value becomes this scope's own override, except a tooling key
// the vault never pushes to a Worker (it is held back, named, and stays in the bundle). Output: names and fingerprints.
import { readFileSync, writeFileSync } from "node:fs";
import { NEVER_PUSH_TO_WORKER as TOOLING_KEYS } from "./cloudflare.ts";
import { decryptEnvelope, valueFingerprint } from "./crypto.ts";
import { HARVEST_FORMAT, harvestEnv } from "./harvest-core.ts";
import { BUNDLE_FORMAT } from "./harvest.ts";
import { resolveScope } from "./resolve.mjs";
import { normalizeKeyEntry, readScopeEnv, writeSchemaProjection, writeScopeEnv } from "./store.mjs";

export function readBundle(path: string) {
  const bundle = JSON.parse(readFileSync(path, "utf8"));
  if (bundle?.format !== BUNDLE_FORMAT) throw new Error(`not_a_harvest_bundle: ${path}`);
  if (!bundle.worker || !bundle.scope || !bundle.env || !bundle.envelope) throw new Error(`harvest_bundle_incomplete: ${path}`);
  return bundle;
}

/** Decrypt the bundle and check that what is inside is what the outside says (Worker, scope, run, names). */
export function openBundle(bundle: any, identity: any): Record<string, string> {
  const payload = decryptEnvelope(bundle.envelope, identity, bundle.scope, harvestEnv(bundle.env, bundle.worker));
  if (payload?.format !== HARVEST_FORMAT) throw new Error("harvest_payload_invalid: unknown format");
  for (const f of ["worker", "scope", "env", "run_id"]) {
    if (payload[f] !== bundle[f]) throw new Error(`harvest_payload_mismatch: ${f} inside the envelope differs from the bundle`);
  }
  const names = Object.keys(payload.secrets || {}).sort();
  if (JSON.stringify(names) !== JSON.stringify([...bundle.names].sort())) throw new Error("harvest_payload_mismatch: the sealed names differ from the bundle's");
  return payload.secrets;
}

export interface RecoverReport {
  added: { name: string; fingerprint: string; overrides?: string }[];
  replaced: { name: string; prev_fingerprint: string; fingerprint: string }[];
  synced: { name: string; fingerprint: string; inherited_from?: string }[];
  held_back: { name: string; reason: string }[];
}

/** Merge the Worker's secrets into (scope, env) and write the envelope once. Returns names and fingerprints only. */
export function mergeHarvest({ storeDir, bundle, secrets, identity, caller = "human", nowIso = new Date().toISOString() }: any): RecoverReport {
  if (bundle.kind === "wallet") return mergeWallet({ storeDir, bundle, secrets, identity, nowIso });
  const { scope, env, worker, run_id: runId } = bundle;
  const existing = readScopeEnv(storeDir, scope, env, identity) || { scope_note: "", keys: {} };
  const resolved = new Map<string, any>(resolveScope({ storeDir, scope, env, identity, caller: "human", touchIdApproved: true }).keys.map((k: any) => [k.name, k]));
  const nextKeys: Record<string, any> = { ...(existing.keys || {}) };
  const report: RecoverReport = { added: [], replaced: [], synced: [], held_back: [] };
  const target = `cf:${worker}`;
  const day = nowIso.slice(0, 10);
  const stamp = (name: string, fp: string) => ({ hmac: fp, secret: name, deployment_id: bundle.deployment?.after || null, at: nowIso, via: "harvest" });

  for (const name of Object.keys(secrets).sort()) {
    const value = String(secrets[name]);
    const fp = valueFingerprint(name, value);
    const local = existing.keys?.[name];
    const above = resolved.get(name);
    if (local) {
      if (local.value === value) {
        nextKeys[name] = { ...local, pushed: { ...(local.pushed || {}), [target]: stamp(name, fp) } };
        report.synced.push({ name, fingerprint: fp });
        continue;
      }
      const prevFp = valueFingerprint(name, local.value);
      const prior = [...(local.prior_values || []), { at: nowIso, fingerprint: prevFp, value: local.value, reason: `replaced by the ${worker} Worker's value (harvest ${runId})` }];
      const history = [...(local.history || []), { at: nowIso, action: "recovered_from_worker", prev_fingerprint: prevFp, fingerprint: fp, summary: `The ${worker} Worker's value taken in (harvest ${runId}); the vault's value moved to prior_values` }];
      nextKeys[name] = normalizeKeyEntry({ value, history, prior_values: prior, pushed: { ...(local.pushed || {}), [target]: stamp(name, fp) } }, local, nowIso);
      report.replaced.push({ name, prev_fingerprint: prevFp, fingerprint: fp });
      continue;
    }
    if (above && above.definedAt !== scope) {
      if (above.value === value) {
        report.synced.push({ name, fingerprint: fp, inherited_from: above.definedAt });
        continue;
      }
      if (TOOLING_KEYS.has(name)) {
        report.held_back.push({ name, reason: `a tooling key that ${above.definedAt} also gives, with another value; left in the bundle` });
        continue;
      }
    }
    const overrides = above && above.definedAt !== scope ? above.definedAt : undefined;
    nextKeys[name] = normalizeKeyEntry({
      value,
      caller,
      tier: "read",
      origin_source: `${target} (vk harvest-cf ${runId})`,
      note: `Taken from the ${worker} Worker's own secret on ${day}.`,
      ...(overrides ? { override_note: `The ${worker} Worker holds its own value; ${overrides} gives another.` } : {}),
      history: [{ at: nowIso, action: "recovered_from_worker", fingerprint: fp, summary: `Taken from the ${worker} Worker (harvest ${runId})` }],
      pushed: { [target]: stamp(name, fp) },
    }, null, nowIso);
    report.added.push({ name, fingerprint: fp, ...(overrides ? { overrides } : {}) });
  }

  writeScopeEnv(storeDir, scope, env, { scope_note: existing.scope_note || "", keys: nextKeys });
  writeSchemaProjection(storeDir, identity);
  return report;
}

/** Note the recovery in the bundle file itself (counts and names, never a value). */
export function markRecovered(path: string, bundle: any, report: RecoverReport, extra: Record<string, unknown> = {}) {
  const recovered = {
    at: new Date().toISOString(),
    added: report.added.length,
    replaced: report.replaced.length,
    synced: report.synced.length,
    held_back: report.held_back.map((h) => h.name),
    ...extra,
  };
  writeFileSync(path, JSON.stringify({ ...bundle, recovered }, null, 2) + "\n", { mode: 0o600 });
  return recovered;
}

/** The names the vault now holds with the Worker's own value: every name taken in or already equal, but a tooling key. */
export const pushableNames = (report: RecoverReport) =>
  [...report.added, ...report.replaced, ...report.synced].map((k) => k.name).filter((n) => !TOOLING_KEYS.has(n)).sort();

/** A wallet from `vk wallet new`: its key filed human-only at tier spend, its address beside it for anyone. All or
 * nothing: when either name is already in the scope or above it, nothing is written and both are held back. */
function mergeWallet({ storeDir, bundle, secrets, identity, nowIso }: any): RecoverReport {
  const { scope, env, run_id: runId, key_name: keyName, address } = bundle;
  const existing = readScopeEnv(storeDir, scope, env, identity) || { scope_note: "", keys: {} };
  const above = new Set(resolveScope({ storeDir, scope, env, identity, caller: "human", touchIdApproved: true }).keys.map((k: any) => k.name));
  const report: RecoverReport = { added: [], replaced: [], synced: [], held_back: [] };
  const names = Object.keys(secrets).sort();
  if (names.some((n) => existing.keys?.[n] || above.has(n))) {
    for (const name of names) report.held_back.push({ name, reason: "a name of this wallet is already in the vault; a new wallet never replaces a key" });
    return report;
  }
  const nextKeys: Record<string, any> = { ...(existing.keys || {}) };
  const made = `Made on ${nowIso.slice(0, 10)} by vk wallet new${bundle.label ? ` (${bundle.label})` : ""}.`;
  for (const name of names) {
    const value = String(secrets[name]);
    const fp = valueFingerprint(name, value);
    const isKey = name === keyName;
    nextKeys[name] = normalizeKeyEntry({
      value,
      caller: isKey ? "human" : "agent-ok",
      tier: isKey ? "spend" : "read",
      desc: isKey ? `Private key of the Ethereum wallet ${address}` : `Public address of the wallet whose key is ${keyName}`,
      shape: isKey ? "^0x[0-9a-f]{64}$" : "^0x[0-9a-fA-F]{40}$",
      origin_source: `vk wallet new (${runId})`,
      note: made,
      history: [{ at: nowIso, action: "created", fingerprint: fp, summary: `Made by vk wallet new (${runId})` }],
    }, null, nowIso);
    report.added.push({ name, fingerprint: fp });
  }
  writeScopeEnv(storeDir, scope, env, { scope_note: existing.scope_note || "", keys: nextKeys });
  writeSchemaProjection(storeDir, identity);
  return report;
}
