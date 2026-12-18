// The key page's facts for every key: what it is for, who issued it, who holds it, where it is deployed,
// when the vault last served it and last rotated it, and what its record is missing. No value is read.
// Owns: the rows and their gaps. Does not own: the records (dossier.mjs) or the serve log (key-uses.ts).
import { inspectKey } from "./dossier.mjs";
import { lastServe, readServes, type LastServe, type Serve } from "./key-uses.ts";

export { readServes };

export type AuditRow = {
  key: string;
  scope: string;
  purpose: string;
  issuer: string;
  holder: string;
  tier: string;
  deployed_to: string[];
  last_served: LastServe | null;
  last_rotated: string | null;
  recorded: string | null;
  expires_at: string | null;
  gaps: string[];
};

type Dossier = {
  key: string;
  defined_in: string;
  owner: string;
  issuer: string;
  desc: string;
  policy: { tier?: string };
  expires_at: string | null;
  expiry_status: string | null;
  sync: { target: string; status: string }[];
  history: { at: string; action: string }[];
};

const DAY = 86_400_000;
export const UNUSED_DAYS = 90;
export const ROTATE_DAYS = 365;

/** The newest rotation on the key's history, or null when it was never rotated in the vault. */
export function lastRotated(history: { at: string; action: string }[] = []): string | null {
  const r = history.filter((h) => h.action === "rotated").map((h) => h.at);
  return r.length ? r[r.length - 1] : null;
}

/**
 * What a key's record is missing. `logSince` is the first serve on the log: a key is called unused only
 * when the log covers the whole window, the key was served nowhere in it and it is deployed nowhere.
 */
export function keyGaps(d: Dossier, served: LastServe | null, logSince: string | null, now = Date.now()): string[] {
  const gaps: string[] = [];
  if (!d.desc) gaps.push("no purpose");
  if (!d.issuer) gaps.push("no issuer");
  if (!d.owner) gaps.push("no holder");
  if (d.expiry_status === "expired") gaps.push("expired");
  if (d.expiry_status === "expiring_soon") gaps.push("expires within 14 days");
  if ((d.sync || []).some((s) => s.status !== "synced")) gaps.push("a deployed copy differs");
  const since = lastRotated(d.history) || (d.history || [])[0]?.at || null;
  if (since && now - Date.parse(since) >= ROTATE_DAYS * DAY) gaps.push(`not rotated in ${ROTATE_DAYS} days`);
  const covered = logSince !== null && now - Date.parse(logSince) >= UNUSED_DAYS * DAY;
  const recent = served !== null && now - Date.parse(served.at) < UNUSED_DAYS * DAY;
  if (covered && !recent && !(d.sync || []).length) gaps.push(`unused ${UNUSED_DAYS} days and deployed nowhere`);
  return gaps;
}

/** The page drawer's three facts for one resolved key (`definedAt` is the scope that defines it). */
export function keyFacts(k: Dossier & { name: string; definedAt: string }, serves: Serve[], now = Date.now()) {
  const served = lastServe(serves, k.name, k.definedAt, now);
  return { last_served: served, last_rotated: lastRotated(k.history), gaps: keyGaps(k, served, serves[0]?.at || null, now) };
}

export function auditRows(dossiers: Dossier[], serves: Serve[], now = Date.now()): AuditRow[] {
  const logSince = serves.length ? serves[0].at : null;
  return dossiers.map((d) => {
    const scope = d.defined_in.slice(0, d.defined_in.lastIndexOf(":"));
    const served = lastServe(serves, d.key, scope, now);
    const firstEntry = (d.history || [])[0];
    return {
      key: d.key,
      scope: d.defined_in,
      purpose: d.desc || "",
      issuer: d.issuer || "",
      holder: d.owner || "",
      tier: d.policy?.tier || "",
      deployed_to: (d.sync || []).map((s) => s.target),
      last_served: served,
      last_rotated: lastRotated(d.history),
      recorded: firstEntry ? firstEntry.at : null,
      expires_at: d.expires_at || null,
      gaps: keyGaps(d, served, logSince, now),
    };
  });
}

/** Every key of the store in one env, read through the dossiers (no value leaves the vault). */
export function auditStore({ storeDir, env = "prod", identity }: { storeDir: string; env?: string; identity: unknown }) {
  const dossiers = inspectKey({ storeDir, env, identity }) as Dossier[];
  const serves = readServes();
  const rows = auditRows(dossiers, serves);
  return { env, log_since: serves.length ? serves[0].at : null, rows };
}

const day = (iso: string | null) => (iso ? iso.slice(0, 10) : "never");

/** The page as text: one block per key with a gap, then a count. `all` prints every key. */
export function renderAudit(a: ReturnType<typeof auditStore>, all = false): string {
  const out: string[] = [];
  const shown = all ? a.rows : a.rows.filter((r) => r.gaps.length);
  for (const r of shown) {
    out.push(`${r.key}  (${r.scope}, ${r.tier || "no tier"})`);
    out.push(`  for:        ${r.purpose || "-"}`);
    out.push(`  issued by:  ${r.issuer || "-"}`);
    out.push(`  held by:    ${r.holder || "-"}`);
    out.push(`  deployed:   ${r.deployed_to.join(", ") || "nowhere"}`);
    const s = r.last_served;
    out.push(`  served:     ${s ? `${day(s.at)} to ${s.program || "?"} in ${s.where || "?"} (${s.count30d} in 30 days)` : "never on record"}`);
    out.push(`  rotated:    ${day(r.last_rotated)}   recorded: ${day(r.recorded)}${r.expires_at ? `   expires: ${day(r.expires_at)}` : ""}`);
    if (r.gaps.length) out.push(`  gaps:       ${r.gaps.join("; ")}`);
    out.push("");
  }
  const withGaps = a.rows.filter((r) => r.gaps.length).length;
  out.push(`${a.rows.length} keys in ${a.env}; ${withGaps} with a gap. Serves on record since ${day(a.log_since)}.`);
  return out.join("\n");
}
