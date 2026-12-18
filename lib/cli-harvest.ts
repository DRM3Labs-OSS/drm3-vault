// CLI handlers for `vk harvest-cf` (agent-safe: public keys only) and `vk recover` (human only: one Touch ID).
// Both print names, counts, ids and fingerprints; neither prints a value or the ciphertext.
import { resolve } from "node:path";
import { isAgentEnvironment, requireTouchId } from "./biometric.mjs";
import { splitTarget } from "./cli-ops.mjs";
import { harvestWorker } from "./harvest.ts";
import { collectBundles, recoverBatch, summaryLine, unlockReason } from "./recover-batch.ts";
import { readVaultMeta } from "./store.mjs";

const say = (s: string) => console.error(`vk: ${s}`);

async function cmdHarvest(opts: any, storeDir: string) {
  if (!opts.worker) throw new Error("--worker <name> is required");
  if (!opts.scope) throw new Error("--scope <scope:env> is required (the scope the secrets belong to)");
  const { scope, env } = splitTarget(opts.scope);
  const res = await harvestWorker({
    storeDir,
    worker: opts.worker,
    scope,
    env,
    accountId: process.env.CLOUDFLARE_ACCOUNT_ID || "",
    apiToken: process.env.CLOUDFLARE_API_TOKEN || "",
    url: opts.url || "",
    path: opts.path || "/health",
    deadlineMin: Number(opts["deadline-min"]) || undefined,
    log: say,
  });
  console.log(JSON.stringify(res, null, 2));
  return res;
}

/** The human gate: refused in an agent session, one Touch ID (or PAM) on a real store, none on a synthetic one. One
 * prompt covers every bundle of the run. */
export function recoverGate(meta: any, bundles: any, env: NodeJS.ProcessEnv = process.env, ask = requireTouchId) {
  if (meta.synthetic) return { ok: true, synthetic: true };
  if (isAgentEnvironment(env)) {
    throw new Error("human_only: vk recover opens the vault's private key; run it in your own Terminal, never from an agent session");
  }
  const auth = ask(unlockReason(Array.isArray(bundles) ? bundles : [bundles]));
  if (!auth.ok) throw new Error(`touch_id_refused: ${auth.error}`);
  return { ok: true, synthetic: false };
}

// After a recovery every value the vault holds for the Worker's names is the Worker's own, byte for byte, so recover
// writes nothing to Cloudflare. Setting them again would be a no-op at best (Cloudflare makes no new version for the
// same values, proved 2026-12-14) and, if the Worker's secret changed after the harvest, would roll that change back.
async function cmdRecover(pos: string[], opts: any, storeDir: string, resolveIdentity: any) {
  if (!pos.length) throw new Error("usage: vk recover <bundle.json | folder> [more ...] [--force] [--json]");
  const { take, skipped } = collectBundles(pos, { force: Boolean(opts.force) });
  for (const s of skipped) say(`${s.worker}: skipped, ${s.reason} (${s.path})`);
  if (!take.length) say("nothing to take in: every bundle named is already taken in");
  const meta = readVaultMeta(storeDir);
  const results = recoverBatch({
    storeDir,
    take,
    gate: (bundles) => recoverGate(meta, bundles),
    resolveIdentity: () => resolveIdentity(storeDir, opts.identity),
    caller: opts.caller || "human",
  });
  for (const r of results) say(summaryLine(r));
  const sum = (f: (r: any) => number) => results.reduce((n, r) => n + f(r), 0);
  const totals = {
    bundles: results.length,
    added: sum((r) => r.report.added.length),
    replaced: sum((r) => r.report.replaced.length),
    synced: sum((r) => r.report.synced.length),
    held_back: sum((r) => r.report.held_back.length),
  };
  if (results.length) {
    say(`${results.length} bundle(s): ${totals.added} added, ${totals.replaced} replaced, ${totals.synced} already equal, ${totals.held_back} held back`);
    say("nothing written to any Worker: each already holds these values. After a rotation, set one from the vault with the `later` command its entry names");
  }
  const bundles = results.map(({ report, ...r }) => ({
    ...r,
    added: opts.json ? report.added : report.added.length,
    replaced: opts.json ? report.replaced : report.replaced.map((k) => k.name),
    synced: opts.json ? report.synced : report.synced.length,
    held_back: opts.json ? report.held_back : report.held_back.map((k) => k.name),
  }));
  const out = { ok: true, worker_unchanged: true, bundles, skipped, totals };
  console.log(JSON.stringify(out, null, 2));
  return out;
}

export async function handleHarvestCommand({ cmd, pos, opts, storeDir, resolveIdentity }: any): Promise<boolean> {
  if (cmd === "harvest-cf") {
    await cmdHarvest(opts, storeDir);
    return true;
  }
  if (cmd === "recover") {
    await cmdRecover(pos, opts, storeDir, resolveIdentity);
    return true;
  }
  return false;
}
