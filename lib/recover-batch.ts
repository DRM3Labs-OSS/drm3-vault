// `vk recover` over several bundles with ONE human unlock: each named bundle file, and every bundle under each named
// folder (such as the store's `harvests/`) that is not taken in yet. The rules per bundle are recover.ts's.
//   - Every file is read before the unlock: a file that is not a harvest bundle, or a named file already taken in
//     (without --force), refuses the whole run before anything is asked or opened.
//   - A bundle found in a folder that was already taken in is skipped and named; --force never re-takes those.
//   - Every bundle is opened before any is written: one that does not open (another vault's, or altered) refuses the
//     whole run with nothing written.
//   - Oldest harvest first, so when one Worker has two bundles the vault ends on the newest value (the older one is
//     kept in the key's encrypted `prior_values`).
import { existsSync, readdirSync, statSync } from "node:fs";
import { join, resolve } from "node:path";
import { markRecovered, mergeHarvest, openBundle, pushableNames, readBundle, type RecoverReport } from "./recover.ts";

export interface Found { path: string; bundle: any }
export interface Skipped { path: string; worker: string; reason: string }

const jsonUnder = (dir: string) =>
  (readdirSync(dir, { recursive: true }) as string[])
    .filter((f) => f.endsWith(".json") && !f.split(/[\\/]/).some((p) => p.startsWith(".")))
    .map((f) => join(dir, f))
    .sort();

/** The bundles a run takes in, oldest harvest first, and the folder bundles it skips. Reads files only. */
export function collectBundles(args: string[], { force = false } = {}): { take: Found[]; skipped: Skipped[] } {
  const seen = new Set<string>();
  const take: Found[] = [];
  const skipped: Skipped[] = [];
  for (const arg of args) {
    const root = resolve(arg);
    if (!existsSync(root)) throw new Error(`no_such_bundle: ${root}`);
    const named = statSync(root).isFile();
    for (const path of named ? [root] : jsonUnder(root)) {
      if (seen.has(path)) continue;
      seen.add(path);
      const bundle = readBundle(path);
      if (bundle.recovered && !(named && force)) {
        if (named) throw new Error(`already_recovered: ${path} was taken in at ${bundle.recovered.at} (pass --force to take it in again)`);
        skipped.push({ path, worker: bundle.worker, reason: `already taken in at ${bundle.recovered.at}` });
        continue;
      }
      take.push({ path, bundle });
    }
  }
  const at = (f: Found) => String(f.bundle.harvested_at || "");
  take.sort((a, b) => at(a).localeCompare(at(b)) || a.path.localeCompare(b.path));
  return { take, skipped };
}

/** What the one unlock prompt says for these bundles. */
export function unlockReason(bundles: any[]): string {
  if (bundles.length === 1) {
    const b = bundles[0];
    if (b.kind === "wallet") return `take in the new wallet ${b.address} into ${b.scope}:${b.env}`;
    return `take in ${b.count} secrets from the ${b.worker} Worker into ${b.scope}:${b.env}`;
  }
  const total = bundles.reduce((n, b) => n + Number(b.count || 0), 0);
  const workers = [...new Set(bundles.map((b) => b.worker))];
  const shown = workers.length > 4 ? `${workers.slice(0, 4).join(", ")} and ${workers.length - 4} more` : workers.join(", ");
  return `take in ${total} secrets from ${workers.length} Workers (${shown}) into the vault`;
}

export interface BundleResult {
  bundle: string; worker: string; scope: string; env: string; count: number; report: RecoverReport; later: string; recovered_at: string;
}

/**
 * Take every collected bundle in after ONE call of `gate` (the human unlock), in order. `resolveIdentity` runs after
 * the gate. Returns names, counts and fingerprints, never a value.
 */
export function recoverBatch({ storeDir, take, gate, resolveIdentity, caller = "human" }: {
  storeDir: string; take: Found[]; gate: (bundles: any[]) => unknown; resolveIdentity: () => any; caller?: string;
}): BundleResult[] {
  if (!take.length) return [];
  gate(take.map((t) => t.bundle));
  const identity = resolveIdentity();
  const opened = take.map((t) => {
    try {
      return { ...t, secrets: openBundle(t.bundle, identity) };
    } catch (err: any) {
      throw new Error(`${err.message} (${t.path}); nothing was taken in`);
    }
  });
  return opened.map(({ path, bundle, secrets }) => {
    const report = mergeHarvest({ storeDir, bundle, secrets, identity, caller });
    const recovered = markRecovered(path, bundle, report);
    const later = bundle.kind === "wallet"
      ? `vk ui (Touch ID) shows the key of ${bundle.address}; nothing to push`
      : `vk push-cf ${bundle.scope}:${bundle.env} --worker ${bundle.worker} --bulk --only <KEY,...>${bundle.health_url ? ` --health ${bundle.health_url}` : ""}`;
    return { bundle: path, worker: bundle.worker, scope: bundle.scope, env: bundle.env, count: bundle.count, report, later, recovered_at: recovered.at as string };
  });
}

/** One line per Worker, names and counts only. */
export function summaryLine(r: BundleResult): string {
  const { added, replaced, synced, held_back: held } = r.report;
  const rep = replaced.length ? ` (${replaced.map((k) => k.name).join(", ")})` : "";
  const hb = held.length ? ` (${held.map((k) => k.name).join(", ")})` : "";
  if (r.worker === "wallet") return `wallet -> ${r.scope}:${r.env}: ${added.length} added, ${held.length} held back${hb}`;
  return `${r.worker} -> ${r.scope}:${r.env}: ${added.length} added, ${replaced.length} replaced${rep}, ${synced.length} already equal, ${held.length} held back${hb}; ${pushableNames(r.report).length} now match the Worker`;
}
