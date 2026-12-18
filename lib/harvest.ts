// `vk harvest-cf`: take a Worker's secrets back from the Worker itself, sealed to the vault's public keys.
// Agent-safe: it reads only vault.json's public keys and never opens an envelope. The Worker reads its own secrets in a
// one-off version held at 0% of the deployment (a version override reaches a 0% version; no request without the
// override and no Durable Object is ever routed to it), answers the run's token with ciphertext only, and the
// deployment is given back to its base version alone at 100% on every way out.
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { mkdirSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { ANSWER_FORMAT, TOKEN_HEADER, harvestEnv, type HarvestConfig } from "./harvest-core.ts";
import { cfClient, deploy, publicBase, readUntilFound, readWorkerState, restoreDeployment, secretBindingNames, SETTLE, uploadHarvestVersion, type Fetch, type Settle } from "./harvest-cf.ts";
import { assertValidEnv, assertValidScope, readVaultMeta, recipientsFor } from "./store.mjs";

export const BUNDLE_FORMAT = "drm3-vault-harvest-bundle/v1";
export const VERSION_BINDING = "VK_HARVEST_VERSION";
export const MAX_DEADLINE_MIN = 15;

export interface HarvestOptions {
  storeDir: string;
  worker: string;
  scope: string;
  env: string;
  accountId: string;
  apiToken: string;
  url?: string;
  path?: string;
  deadlineMin?: number;
  pollMs?: number;
  pollTries?: number;
  settle?: Settle;
  fetchImpl?: Fetch;
  now?: () => number;
  log?: (s: string) => void;
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/** Ask the harvest version, through the version override, until it answers this run (propagation takes seconds). */
async function askHarvest(fetchImpl: Fetch, url: string, worker: string, versionId: string, token: string, runId: string, tries: number, pollMs: number) {
  for (let i = 0; i < tries; i++) {
    const res = await fetchImpl(url, {
      headers: {
        [TOKEN_HEADER]: token,
        "Cloudflare-Workers-Version-Overrides": `${worker}="${versionId}"`,
        "Cache-Control": "no-cache",
        "User-Agent": "drm3-vault-harvest",
      },
    }).catch(() => null);
    if (res?.ok && /json/.test(res.headers.get("content-type") || "")) {
      const j: any = await res.json().catch(() => null);
      if (j?.format === ANSWER_FORMAT && j.run_id === runId) return j;
    } else if (res) {
      await res.body?.cancel().catch(() => {});
    }
    if (i < tries - 1) await sleep(pollMs);
  }
  return null;
}

/** Check the answer before it is kept: a sealed envelope for this scope, this Worker and these recipients. */
function checkAnswer(ans: any, { scope, env, worker, versionId, names, recipientIds }: any) {
  const e = ans?.envelope;
  if (e?.format !== "drm3-vault-envelope/v1" || e.scope !== scope || e.env !== harvestEnv(env, worker)) throw new Error("harvest_answer_invalid: the envelope is not bound to this scope and Worker");
  const ids = (e.recipients || []).map((r: any) => r.id).sort();
  if (JSON.stringify(ids) !== JSON.stringify([...recipientIds].sort())) throw new Error("harvest_answer_invalid: the envelope's recipients are not the vault's");
  if (ans.version_id !== versionId) throw new Error(`harvest_answer_invalid: answered by version ${ans.version_id}, not ${versionId}`);
  if (!Array.isArray(ans.names) || ans.count !== ans.names.length || ans.names.some((n: string) => !names.includes(n))) throw new Error("harvest_answer_invalid: names or count do not match the Worker's list");
  if (typeof e.ciphertext !== "string" || !e.ciphertext) throw new Error("harvest_answer_invalid: no ciphertext");
}

export async function harvestWorker(o: HarvestOptions) {
  const { storeDir, worker, scope, env } = o;
  const log = o.log || (() => {});
  const now = o.now || (() => Date.now());
  const fetchImpl = o.fetchImpl || globalThis.fetch;
  if (!/^[a-z0-9][a-z0-9-]*$/.test(String(worker || ""))) throw new Error(`invalid_worker_name: ${worker}`);
  assertValidScope(scope);
  assertValidEnv(env);
  const meta = readVaultMeta(storeDir);
  const recipients = recipientsFor(meta, scope, env).map((r: any) => ({ id: r.id, pub: r.pub }));
  const minRecipients = meta.min_recipients ?? 2;
  if (recipients.length < minRecipients) throw new Error(`insufficient_recipients: ${scope}:${env} has ${recipients.length}, requires ${minRecipients}`);
  const deadlineMin = Math.min(Math.max(Number(o.deadlineMin) || MAX_DEADLINE_MIN, 1), MAX_DEADLINE_MIN);

  const cf = cfClient({ accountId: o.accountId, apiToken: o.apiToken, fetchImpl });
  const settle = o.settle || SETTLE;
  const state = await readWorkerState(cf, worker, settle);
  if (!state.secretNames.length) throw new Error(`no_secrets: ${worker} holds no secret_text secret`);
  const base = await publicBase(cf, worker, o.url);
  const url = `${base}${o.path || "/health"}`;
  log(`${worker}: ${state.secretNames.length} secrets, version ${state.baseVersion} at 100%, ${state.classNames.length} classes and ${state.handlers.length} handlers (${state.handlers.join(", ") || "none"}) kept as stubs; asking ${url}`);

  const token = randomBytes(32).toString("base64url");
  const runId = randomUUID();
  const deadlineMs = now() + deadlineMin * 60_000;
  const cfg: HarvestConfig = {
    worker, scope, env, run_id: runId, deadline_ms: deadlineMs, names: state.secretNames, recipients, min_recipients: minRecipients,
    token_sha256: createHash("sha256").update(token).digest("hex"), version_binding: VERSION_BINDING,
  };
  const until = new Date(deadlineMs).toISOString();
  const versionId = await uploadHarvestVersion(cf, worker, cfg, state.classNames, `drm3-vault harvest ${runId.slice(0, 8)}: held at 0%, answers one token until ${until}`, state.handlers);
  const uploaded = await readUntilFound(cf, `/workers/scripts/${worker}/versions/${versionId}`, settle);
  const kept = secretBindingNames(uploaded);
  const want = [...state.secretNames, ...state.otherSecretNames].sort();
  if (JSON.stringify(kept) !== JSON.stringify(want)) {
    throw new Error(`harvest_version_secrets_differ: ${versionId} kept ${kept.length} secrets, the Worker holds ${want.length}; nothing was deployed`);
  }
  log(`uploaded ${versionId}: it kept the same ${kept.length} secret names; deploying it at 0% beside ${state.baseVersion} at 100%`);

  const split = await deploy(cf, worker, [
    { version_id: state.baseVersion, percentage: 100 },
    { version_id: versionId, percentage: 0 },
  ], `drm3-vault harvest ${runId.slice(0, 8)}: one-off version held at 0%, takes no traffic`);
  let answer: any = null;
  let restore: any = null;
  try {
    answer = await askHarvest(fetchImpl, url, worker, versionId, token, runId, o.pollTries ?? 30, o.pollMs ?? 2000);
  } finally {
    restore = await restoreDeployment(cf, worker, split, state.baseVersion, versionId, runId, settle);
    log(restore.restored ? `deployment ${restore.deploymentId}: ${state.baseVersion} alone at 100% again` : `the deployment changed under the harvest (${restore.deploymentId}); the harvest version is not in it, nothing restored`);
  }
  if (!answer) throw new Error(`harvest_no_answer: ${versionId} did not answer through the override within the polls; the deployment was given back`);
  checkAnswer(answer, { scope, env, worker, versionId, names: state.secretNames, recipientIds: recipients.map((r: any) => r.id) });

  const harvestedAt = new Date(now()).toISOString();
  const bundle = {
    format: BUNDLE_FORMAT,
    worker, scope, env, run_id: runId, harvested_at: harvestedAt,
    harvest_version_id: versionId,
    deployment: { before: state.deploymentId, base_version: state.baseVersion, split: split.id, after: restore.deploymentId, restored: restore.restored },
    health_url: `${base}/health`,
    count: answer.count,
    names: answer.names,
    missing: answer.missing || [],
    not_harvested: state.otherSecretNames,
    envelope: answer.envelope,
    recovered: null,
  };
  const dir = join(resolve(storeDir), "harvests", worker);
  mkdirSync(dir, { recursive: true });
  const bundlePath = join(dir, `${harvestedAt.replace(/[:.]/g, "-")}-${runId.slice(0, 8)}.json`);
  writeFileSync(bundlePath, JSON.stringify(bundle, null, 2) + "\n", { mode: 0o600 });
  const { envelope: _sealed, ...summary } = bundle;
  return { ok: true, bundlePath, ...summary };
}
