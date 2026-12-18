// Direct Cloudflare Worker secret sync + deployment bounce verification + envelope sync stamping.
// One key at a time (PUT /secrets, a new deployment each), or every key in one change (`bulk`: PATCH /secrets-bulk,
// one new version and deployment). Either way only while the Worker serves one version at 100% that is also its
// newest upload: Cloudflare refuses a secret change otherwise (error 10215), and the vault says so before writing.
import { valueFingerprint } from "./crypto.ts";
import { resolveScope } from "./resolve.mjs";
import { readScopeEnv, writeSchemaProjection, writeScopeEnv } from "./store.mjs";

export const NEVER_PUSH_TO_WORKER = new Set<string>([
  "CLOUDFLARE_API_TOKEN",
  "CLOUDFLARE_OPS_TOKEN",
  "CLOUDFLARE_API_KEY",
  "CLOUDFLARE_GLOBAL_KEY",
  "CF_API_KEY",
  "CF_GLOBAL_KEY",
  "CLOUDFLARE_ACCOUNT_ID",
  "GITHUB_TOKEN",
  "NPM_TOKEN",
]);

function resolveCfCreds(resolvedKeys: any[], storeDir: string, env: string, identity: any) {
  let accountId = process.env.CLOUDFLARE_ACCOUNT_ID || "";
  let apiToken = process.env.CLOUDFLARE_API_TOKEN || "";
  const pick = (keys) => {
    for (const k of keys) {
      if (!accountId && k.name === "CLOUDFLARE_ACCOUNT_ID") accountId = k.value;
      if (!apiToken && k.name === "CLOUDFLARE_API_TOKEN") apiToken = k.value;
    }
  };
  pick(resolvedKeys);
  if (!accountId || !apiToken) {
    try {
      pick(resolveScope({ storeDir, scope: "commons", env, identity, caller: "human" }).keys);
    } catch {}
  }
  if (!accountId) throw new Error("missing_cloudflare_account_id: store CLOUDFLARE_ACCOUNT_ID in commons or env");
  if (!apiToken) throw new Error("missing_cloudflare_api_token: store CLOUDFLARE_API_TOKEN in commons or env");
  return { accountId, apiToken };
}

function selectCandidates(resolvedKeys: any[], liveNames: Set<string>, { stripPrefix, onlyKeys, allowNew }: { stripPrefix: string; onlyKeys: string[]; allowNew: boolean }) {
  const byTarget = new Map<string, any>();
  for (const k of resolvedKeys) {
    if (NEVER_PUSH_TO_WORKER.has(k.name)) continue;
    const stripped = stripPrefix && k.name.startsWith(stripPrefix);
    if (stripPrefix && onlyKeys.length === 0 && k.origin.type === "inherited" && !stripped) {
      // Only push inherited root keys automatically when already present on the live Worker (handled below).
    }
    const targetName = stripped ? k.name.slice(stripPrefix.length) : k.name;
    if (!targetName || NEVER_PUSH_TO_WORKER.has(targetName)) continue;
    if (onlyKeys.length && !onlyKeys.includes(k.name) && !onlyKeys.includes(targetName)) continue;
    byTarget.set(targetName, {
      vaultKey: k.name,
      targetName,
      value: k.value,
      definedAt: k.definedAt,
      tier: k.tier,
      fp: valueFingerprint(k.name, k.value),
    });
  }
  const toPush: any[] = [];
  const skippedNotOnWorker: any[] = [];
  for (const cand of byTarget.values()) {
    if (allowNew || liveNames.has(cand.targetName)) toPush.push(cand);
    else skippedNotOnWorker.push({ vaultKey: cand.vaultKey, targetName: cand.targetName });
  }
  return { toPush, skippedNotOnWorker };
}

async function pollHealth(healthUrl: string, fetchImpl: typeof globalThis.fetch) {
  if (!healthUrl) return null;
  let lastStatus = 0;
  let lastVersion: string | null = null;
  for (let i = 0; i < 3; i++) {
    const res = await fetchImpl(healthUrl, { headers: { "Cache-Control": "no-cache" } });
    lastStatus = res.status;
    try {
      const j = await res.json();
      lastVersion = j?.version ?? null;
    } catch {}
    if (res.ok) return { url: healthUrl, status: res.status, version: lastVersion };
    if (i < 2) await new Promise((r) => setTimeout(r, 1200));
  }
  throw new Error(`post_bounce_health_failed: ${healthUrl} HTTP ${lastStatus}`);
}

function stampSyncedTargets({ storeDir, env, identity, worker, afterDeploymentId, toPush }: any) {
  const stamp = new Date().toISOString();
  const byScope = new Map<string, any[]>();
  for (const c of toPush) {
    if (!byScope.has(c.definedAt)) byScope.set(c.definedAt, []);
    byScope.get(c.definedAt).push(c);
  }
  for (const [defScope, items] of byScope) {
    const payload = readScopeEnv(storeDir, defScope, env, identity);
    if (!payload) continue;
    const nextKeys = { ...payload.keys };
    for (const c of items) {
      const prev = nextKeys[c.vaultKey];
      if (!prev) continue;
      nextKeys[c.vaultKey] = {
        ...prev,
        pushed: {
          ...(prev.pushed || {}),
          [`cf:${worker}`]: {
            hmac: c.fp,
            secret: c.targetName,
            deployment_id: afterDeploymentId,
            at: stamp,
          },
        },
      };
    }
    writeScopeEnv(storeDir, defScope, env, { scope_note: payload.scope_note || "", keys: nextKeys });
  }
  writeSchemaProjection(storeDir, identity);
}

/**
 * Push decrypted scope secrets from memory to a live Cloudflare Worker via Cloudflare REST API,
 * read until the Worker's deployment moves to the new version (`bounced`), verify /health, and record
 * pushed["cf:<worker>"] HMAC stamps back into the defining vault envelopes.
 */
export async function pushCloudflareWorkerSecrets({
  storeDir,
  scope,
  env,
  worker,
  identity,
  stripPrefix = "",
  onlyKeys = [],
  allowNew = false,
  healthUrl = "",
  dryRun = false,
  touchIdApproved = false,
  bulk = false,
  settleTries = 24,
  settleMs = 5000,
  fetchImpl = globalThis.fetch,
}: any) {
  if (!/^[a-z0-9-]+$/.test(String(worker || ""))) throw new Error(`invalid_worker_name: ${worker}`);
  const resolved = resolveScope({ storeDir, scope, env, identity, caller: "human", touchIdApproved });
  const { accountId, apiToken } = resolveCfCreds(resolved.keys, storeDir, env, identity);

  const cfJson = async (path: string, init: any = {}) => {
    const res = await fetchImpl(`https://api.cloudflare.com/client/v4${path}`, {
      ...init,
      headers: { ...(init.headers || {}), Authorization: `Bearer ${apiToken}` },
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok || data.success === false) {
      const codes = (data.errors || []).map((e: any) => e.code).filter(Boolean).join(",");
      throw new Error(`cf_api_error: ${path.split("?")[0]} HTTP ${res.status}${codes ? ` (codes ${codes})` : ""}`);
    }
    return data;
  };

  const beforeDep = await cfJson(`/accounts/${accountId}/workers/scripts/${worker}/deployments`);
  const beforeTop = beforeDep.result?.deployments?.[0] || null;
  const beforeDeploymentId = beforeTop?.id || null;
  const latest = (await cfJson(`/accounts/${accountId}/workers/scripts/${worker}/versions?per_page=1`)).result?.items?.[0]?.id || null;
  const single = beforeTop?.versions?.length === 1 && beforeTop.versions[0].percentage === 100 ? beforeTop.versions[0].version_id : null;
  const notReady = !single
    ? `${worker} is in a gradual deployment; Cloudflare takes no secret change until one version serves 100%`
    : latest !== single
      ? `${worker}'s newest upload ${latest} is not the version it serves (${single}); Cloudflare takes no secret change until a deploy`
      : null;
  const secList = await cfJson(`/accounts/${accountId}/workers/scripts/${worker}/secrets`);
  const liveNames = new Set((secList.result || []).map((s) => s.name));

  const { toPush, skippedNotOnWorker } = selectCandidates(resolved.keys, liveNames, { stripPrefix, onlyKeys, allowNew });
  for (const c of toPush) {
    if (c.tier === "spend" && !touchIdApproved) throw new Error(`spend_requires_touch_id: ${c.vaultKey}`);
  }

  if (dryRun) {
    return {
      ok: true,
      dryRun: true,
      worker,
      scope,
      env,
      beforeDeploymentId,
      plannedCount: toPush.length,
      planned: toPush.map((c) => ({ vaultKey: c.vaultKey, workerSecret: c.targetName, definedAt: c.definedAt, fingerprint: c.fp })),
      skippedNotOnWorker,
      ready: notReady ? { ok: false, reason: notReady } : { ok: true },
      mode: bulk ? "bulk" : "per-key",
    };
  }
  if (notReady && toPush.length) throw new Error(`worker_not_ready: ${notReady}. Nothing was written`);

  if (bulk && toPush.length) {
    const secrets = Object.fromEntries(toPush.map((c) => [c.targetName, { name: c.targetName, text: c.value, type: "secret_text" }]));
    await cfJson(`/accounts/${accountId}/workers/scripts/${worker}/secrets-bulk`, {
      method: "PATCH",
      headers: { "Content-Type": "application/merge-patch+json" },
      body: JSON.stringify({ secrets }),
    });
  } else {
    for (const c of toPush) {
      await cfJson(`/accounts/${accountId}/workers/scripts/${worker}/secrets`, {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ name: c.targetName, text: c.value, type: "secret_text" }),
      });
    }
  }

  // Each secret write makes a new version and deploys it. The deployment list lags a write on some replicas (up to a
  // minute, measured 2026-12-14), so it is read until it moves. The vault never re-deploys the version from before the
  // push to force a "bounce": that version holds the old secrets, so it would roll the push back.
  let afterDeploymentId = beforeDeploymentId;
  for (let i = 0; toPush.length > 0 && i < settleTries && afterDeploymentId === beforeDeploymentId; i++) {
    if (i) await new Promise((r) => setTimeout(r, settleMs));
    afterDeploymentId = (await cfJson(`/accounts/${accountId}/workers/scripts/${worker}/deployments`)).result?.deployments?.[0]?.id || null;
  }
  const bounced = Boolean(afterDeploymentId && afterDeploymentId !== beforeDeploymentId);
  // Cloudflare makes no new version when every value sent is the one the Worker holds (proved 2026-12-14): say so.
  const newVersion = bounced || (toPush.length > 0 && (await cfJson(`/accounts/${accountId}/workers/scripts/${worker}/versions?per_page=1`)).result?.items?.[0]?.id !== latest);
  if (toPush.length > 0) {
    stampSyncedTargets({ storeDir, env, identity, worker, afterDeploymentId, toPush });
  }
  const health = await pollHealth(healthUrl, fetchImpl);

  return {
    ok: true,
    dryRun: false,
    worker,
    scope,
    env,
    beforeDeploymentId,
    afterDeploymentId,
    bounced,
    newVersion,
    ...(toPush.length && !newVersion ? { note: "Cloudflare made no new version: the Worker already held every value sent" } : {}),
    mode: bulk ? "bulk" : "per-key",
    pushedCount: toPush.length,
    pushed: toPush.map((c) => ({ vaultKey: c.vaultKey, workerSecret: c.targetName, definedAt: c.definedAt, fingerprint: c.fp })),
    skippedNotOnWorker,
    health,
  };
}
