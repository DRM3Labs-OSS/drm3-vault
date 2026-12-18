// Cloudflare API steps of a harvest: read the Worker's state, upload the one-off version, hold it at 0%, give the
// deployment back. Names, ids and percentages only; no secret value passes through this module.
import { readFileSync } from "node:fs";
import { stripTypeScriptTypes } from "node:module";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import type { HarvestConfig } from "./harvest-core.ts";
import { handlerStub, harvestMainJs } from "./harvest-stubs.ts";

export { EVENT_HANDLERS, HANDLER_STUBS, handlerStub, harvestMainJs } from "./harvest-stubs.ts";

export type Fetch = typeof globalThis.fetch;
export type Cf = (path: string, init?: RequestInit) => Promise<any>;

/** A JSON client for the account's Workers API. An error names the path, the status and Cloudflare's error codes. */
export function cfClient({ accountId, apiToken, fetchImpl = globalThis.fetch }: { accountId: string; apiToken: string; fetchImpl?: Fetch }): Cf {
  if (!accountId || !apiToken) throw new Error("missing_cloudflare_credentials: CLOUDFLARE_ACCOUNT_ID and CLOUDFLARE_API_TOKEN must be in the environment");
  return async (path, init = {}) => {
    const res = await fetchImpl(`https://api.cloudflare.com/client/v4/accounts/${accountId}${path}`, {
      ...init,
      headers: { ...((init.headers as Record<string, string>) || {}), Authorization: `Bearer ${apiToken}` },
    });
    const data: any = await res.json().catch(() => ({}));
    if (!res.ok || data.success === false) {
      const codes = (data.errors || []).map((e: any) => `${e.code}${e.message ? ` ${String(e.message).slice(0, 160)}` : ""}`).join("; ");
      throw new Error(`cf_api_error: ${path.split("?")[0]} HTTP ${res.status}${codes ? ` (${codes})` : ""}`);
    }
    return data.result;
  };
}

export const SECRET_TYPES = new Set(["secret_text", "secret_key"]);

export interface WorkerState {
  deploymentId: string;
  baseVersion: string;
  secretNames: string[];
  otherSecretNames: string[];
  classNames: string[];
  handlers: string[];
}

/** How many reads must agree, how far apart, and how many tries. Measured 2026-12-14: the API's deployment and version
 *  lists lag a write by up to a minute on some replicas, so one read can show the deployment before the last one. */
export interface Settle {
  reads: number;
  gapMs: number;
  windows: number;
}
export const SETTLE: Settle = { reads: 6, gapMs: 5000, windows: 4 };
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const readTop = async (cf: Cf, worker: string) => (await cf(`/workers/scripts/${worker}/deployments`))?.deployments?.[0] || null;

/** The deployment and the newest upload, once `reads` reads in a row agree. */
export async function settledTop(cf: Cf, worker: string, s: Settle = SETTLE) {
  for (let w = 0; w < s.windows; w++) {
    let first = "";
    let agreed = 0;
    let top: any = null;
    let latest: string | null = null;
    for (let i = 0; i < s.reads; i++) {
      if (i) await sleep(s.gapMs);
      top = await readTop(cf, worker);
      latest = (await cf(`/workers/scripts/${worker}/versions?per_page=1`))?.items?.[0]?.id || null;
      const key = JSON.stringify([top?.id, top?.versions, latest]);
      if (i === 0) first = key;
      if (key !== first) break;
      agreed++;
    }
    if (agreed === s.reads) return { top, latest };
    await sleep(s.gapMs);
  }
  throw new Error(`api_reads_unsettled: ${worker}'s deployment reads kept disagreeing; a deploy is still settling, try again in a few minutes`);
}

export const HARVEST_COMPAT_DATE = "2025-09-01";

/** Read a path until it answers (a version just uploaded is not on every replica at once). */
export async function readUntilFound(cf: Cf, path: string, s: Settle = SETTLE) {
  let last: unknown = null;
  for (let i = 0; i < s.reads * s.windows; i++) {
    if (i) await sleep(s.gapMs);
    try {
      return await cf(path);
    } catch (err) {
      last = err;
    }
  }
  throw last;
}

/**
 * The Worker as it stands: one version at 100%, which is also its newest upload (a version uploaded and not deployed
 * may hold other secrets, and Cloudflare inherits secrets from the newest one), its secret names, and every class it
 * exports (each Durable Object class must stay exported, or Cloudflare refuses the upload as a lifecycle change).
 */
export async function readWorkerState(cf: Cf, worker: string, s: Settle = SETTLE): Promise<WorkerState> {
  const { top, latest } = await settledTop(cf, worker, s);
  if (!top?.versions?.length) throw new Error(`no_deployment: ${worker} has no deployment`);
  if (top.versions.length !== 1 || top.versions[0].percentage !== 100) {
    throw new Error(`deployment_split: ${worker} is in a gradual deployment (${top.versions.map((v: any) => `${v.version_id}@${v.percentage}%`).join(", ")}); harvest only from one version at 100%`);
  }
  const baseVersion = top.versions[0].version_id;
  if (latest !== baseVersion) {
    throw new Error(`latest_version_not_deployed: ${worker} serves ${baseVersion} but its newest upload is ${latest}; deploy first`);
  }
  const list = (await cf(`/workers/scripts/${worker}/secrets`)) || [];
  const secretNames = list.filter((s: any) => s.type === "secret_text").map((s: any) => s.name).sort();
  const otherSecretNames = list.filter((s: any) => s.type !== "secret_text").map((s: any) => s.name).sort();
  const base = await cf(`/workers/scripts/${worker}/versions/${baseVersion}`);
  const baseSecrets = secretBindingNames(base);
  const listed = [...secretNames, ...otherSecretNames].sort();
  if (JSON.stringify(baseSecrets) !== JSON.stringify(listed)) {
    throw new Error(`secret_list_mismatch: ${worker}'s secret list and its deployed version's secret bindings differ`);
  }
  const classes = new Set<string>();
  for (const h of base?.resources?.script?.named_handlers || []) if (h?.name) classes.add(h.name);
  const namespaces = (await cf(`/workers/durable_objects/namespaces?per_page=1000`)) || [];
  for (const ns of namespaces) if (ns?.script === worker && ns?.class) classes.add(ns.class);
  for (const c of classes) if (!/^[A-Za-z_$][\w$]*$/.test(c)) throw new Error(`unexpected_class_name: ${c}`);
  const handlers = [...new Set<string>(base?.resources?.script?.handlers || [])].filter((h) => h !== "fetch").sort();
  for (const h of handlers) if (!handlerStub(h)) throw new Error(`unexpected_handler: ${worker} exports a ${h} handler the harvest version has no stub for; nothing was uploaded`);
  return { deploymentId: top.id, baseVersion, secretNames, otherSecretNames, classNames: [...classes].sort(), handlers };
}

/** Names of the secret bindings a version holds, sorted. */
export function secretBindingNames(version: any): string[] {
  return (version?.resources?.bindings || []).filter((b: any) => SECRET_TYPES.has(b.type)).map((b: any) => b.name).sort();
}

/** The address a request reaches the Worker on: given, its first custom domain, or its workers.dev name. */
export async function publicBase(cf: Cf, worker: string, given = ""): Promise<string> {
  if (given) return given.replace(/\/+$/, "");
  const domains = (await cf(`/workers/domains?service=${encodeURIComponent(worker)}`)) || [];
  const d = domains.find((x: any) => x.service === worker && x.environment === "production") || domains[0];
  if (d?.hostname) return `https://${d.hostname}`;
  const sub = await cf(`/workers/scripts/${worker}/subdomain`).catch(() => null);
  if (sub?.enabled) {
    const acct = await cf(`/workers/subdomain`);
    if (acct?.subdomain) return `https://${worker}.${acct.subdomain}.workers.dev`;
  }
  throw new Error(`no_public_address: ${worker} has no custom domain and no workers.dev address; pass --url`);
}

const CORE_PATH = join(dirname(fileURLToPath(import.meta.url)), "harvest-core.ts");

/** The core module as the Worker runs it: lib/harvest-core.ts with its types stripped. */
export function harvestCoreJs(): string {
  const emit = process.emitWarning;
  process.emitWarning = (() => undefined) as typeof process.emitWarning; // stripTypeScriptTypes announces itself as experimental
  try {
    return stripTypeScriptTypes(readFileSync(CORE_PATH, "utf8"));
  } finally {
    process.emitWarning = emit;
  }
}


/** Upload the one-off version: no binding of its own but the version id, every secret kept from the Worker. */
export async function uploadHarvestVersion(cf: Cf, worker: string, cfg: HarvestConfig, classNames: string[], message: string, handlers: string[] = []): Promise<string> {
  const form = new FormData();
  const metadata = {
    main_module: "harvest.mjs",
    compatibility_date: HARVEST_COMPAT_DATE,
    bindings: [{ type: "version_metadata", name: cfg.version_binding }],
    keep_bindings: ["secret_text", "secret_key"],
    annotations: { "workers/message": message.slice(0, 100), "workers/tag": "vault-harvest" },
  };
  form.set("metadata", JSON.stringify(metadata));
  form.set("harvest.mjs", new File([harvestMainJs(cfg, classNames, handlers)], "harvest.mjs", { type: "application/javascript+module" }));
  form.set("harvest-core.mjs", new File([harvestCoreJs()], "harvest-core.mjs", { type: "application/javascript+module" }));
  const res = await cf(`/workers/scripts/${worker}/versions?bindings_inherit=strict`, { method: "POST", body: form });
  const id = res?.id;
  if (!id) throw new Error("harvest_upload_no_id: Cloudflare answered without a version id");
  return id;
}

/** Deploy `versions` ([{ version_id, percentage }]); the new deployment's id and Cloudflare's time for it. */
export async function deploy(cf: Cf, worker: string, versions: { version_id: string; percentage: number }[], message: string): Promise<{ id: string; createdOn: string | null }> {
  const res = await cf(`/workers/scripts/${worker}/deployments`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ strategy: "percentage", versions, annotations: { "workers/message": message.slice(0, 100) } }),
  });
  if (!res?.id) throw new Error("deploy_no_id: Cloudflare answered without a deployment id");
  return { id: res.id, createdOn: res.created_on || null };
}

/**
 * Give the deployment back: deploy the base version alone at 100%, unless a deployment made after the harvest's split
 * is seen (someone else's; it is left as it is and reported). A read that shows the deployment from before the split is
 * a lagging replica: it is read again, and if only such reads come, the split is the newest write known (the ship lock
 * keeps releases out), so the deployment is given back all the same.
 */
export async function restoreDeployment(cf: Cf, worker: string, split: { id: string; createdOn: string | null }, baseVersion: string, harvestVersion: string, runId: string, s: Settle = SETTLE) {
  let sawSplit = false;
  for (let i = 0; i < s.reads * s.windows && !sawSplit; i++) {
    if (i) await sleep(s.gapMs);
    const top = await readTop(cf, worker);
    if (top?.id === split.id) sawSplit = true;
    else if (top?.created_on && split.createdOn && Date.parse(top.created_on) > Date.parse(split.createdOn)) {
      if ((top.versions || []).some((v: any) => v.version_id === harvestVersion)) {
        throw new Error(`harvest_version_still_deployed: ${worker} deployment ${top.id} holds ${harvestVersion}; remove it by hand`);
      }
      return { restored: false, changedUnderUs: true, deploymentId: top.id, laggingReads: false };
    }
  }
  const after = await deploy(cf, worker, [{ version_id: baseVersion, percentage: 100 }], `drm3-vault harvest ${runId.slice(0, 8)} done: base version back at 100%`);
  for (let i = 0; i < s.reads * s.windows; i++) {
    if (i) await sleep(s.gapMs);
    const now = await readTop(cf, worker);
    if (now?.id === after.id) {
      const ok = now.versions?.length === 1 && now.versions[0].version_id === baseVersion && now.versions[0].percentage === 100;
      if (!ok) throw new Error(`restore_unconfirmed: ${worker} deployment ${after.id} reads ${JSON.stringify(now.versions || [])}`);
      return { restored: true, changedUnderUs: false, deploymentId: after.id, laggingReads: !sawSplit };
    }
  }
  throw new Error(`restore_unconfirmed: ${worker} deployment ${after.id} was made but no read has shown it yet; read the deployments again`);
}
