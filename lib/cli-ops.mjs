// CLI handlers for key lifecycle & migration operations (inspect, meta, rotate, move/restore-dotenv-key).
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { isAgentEnvironment } from "./biometric.mjs";
import { pushCloudflareWorkerSecrets } from "./cloudflare.ts";
import { inspectKey, rotateKeyValue, unsetKey, updateKeyMeta } from "./dossier.mjs";
import { diffDotenv, importDotenv, moveDotenvKey, restoreDotenvKey } from "./dotenv.mjs";
import { exportDotenv, retireDotenv } from "./dotenv-retire.mjs";

export function splitTarget(target) {
  const idx = String(target || "").lastIndexOf(":");
  if (idx <= 0) throw new Error("target must be <scope>:<env>");
  return { scope: target.slice(0, idx), env: target.slice(idx + 1) };
}

export function keyMetaFromOpts(opts) {
  return {
    desc: opts.desc,
    note: opts.note,
    override_note: opts["override-note"],
    owner: opts.owner,
    origin_source: opts["origin-source"],
    caller: opts.caller,
    tier: opts.tier,
    shape: opts.shape,
    egress: opts.egress ? opts.egress.split(",").map((s) => s.trim()).filter(Boolean) : undefined,
    issuer: opts.issuer,
    expires_at: opts["expires-at"],
  };
}

export async function handleLifecycleCommand({ cmd, pos, opts, storeDir, resolveIdentity }) {
  if (cmd === "inspect") {
    const identity = resolveIdentity(storeDir, opts.identity);
    const includeNotes = !isAgentEnvironment(process.env);
    const res = inspectKey({ storeDir, key: pos[0] || null, env: opts.env || "prod", identity, includeNotes });
    console.log(JSON.stringify(res, null, 2));
    return true;
  }
  if (cmd === "meta") {
    const { scope, env } = splitTarget(pos[0]);
    const identity = resolveIdentity(storeDir, opts.identity);
    const res = updateKeyMeta({
      storeDir,
      scope,
      env,
      key: pos[1],
      identity,
      patch: keyMetaFromOpts(opts),
      summary: opts.summary || "Metadata updated",
    });
    console.log(JSON.stringify(res, null, 2));
    return true;
  }
  if (cmd === "rotate") {
    const { scope, env } = splitTarget(pos[0]);
    const identity = resolveIdentity(storeDir, opts.identity);
    const newValue = readFileSync(0, "utf8").replace(/\r?\n$/, "");
    const res = rotateKeyValue({
      storeDir,
      scope,
      env,
      key: pos[1],
      newValue,
      identity,
      reason: opts.reason || "Key rotated",
    });
    console.log(JSON.stringify(res, null, 2));
    return true;
  }
  if (cmd === "import-dotenv") {
    const { scope, env } = splitTarget(pos[0]);
    const res = importDotenv({
      storeDir,
      scope,
      env,
      dotenvPath: resolve(pos[1]),
      identity: resolveIdentity(storeDir, opts.identity),
      dryRun: Boolean(opts["dry-run"]),
    });
    console.log(JSON.stringify(res, null, 2));
    return true;
  }
  if (cmd === "diff-dotenv") {
    const { scope, env } = splitTarget(pos[0]);
    const res = diffDotenv({
      storeDir,
      scope,
      env,
      dotenvPath: resolve(pos[1]),
      identity: resolveIdentity(storeDir, opts.identity),
    });
    console.log(JSON.stringify(res, null, 2));
    if (!res.ok) process.exitCode = 1;
    return true;
  }
  if (cmd === "move-dotenv-key") {
    const { scope, env } = splitTarget(pos[0]);
    const res = moveDotenvKey({
      storeDir,
      scope,
      env,
      dotenvPath: resolve(pos[1]),
      key: pos[2],
      identity: resolveIdentity(storeDir, opts.identity),
      meta: keyMetaFromOpts(opts),
    });
    console.log(JSON.stringify(res, null, 2));
    return true;
  }
  if (cmd === "restore-dotenv-key") {
    const { scope, env } = splitTarget(pos[0]);
    const res = restoreDotenvKey({
      storeDir,
      scope,
      env,
      dotenvPath: resolve(pos[1]),
      key: pos[2],
      identity: resolveIdentity(storeDir, opts.identity),
    });
    console.log(JSON.stringify(res, null, 2));
    return true;
  }
  if (cmd === "retire-dotenv") {
    const { scope, env } = splitTarget(pos[0]);
    const res = retireDotenv({
      storeDir,
      scope,
      env,
      dotenvPath: resolve(pos[1]),
      identity: resolveIdentity(storeDir, opts.identity),
      defaultCaller: opts.caller || "agent-ok",
      defaultTier: opts.tier || "read",
      owner: opts.owner || "",
      issuer: opts.issuer || "",
      originLabel: opts["origin-label"] || "",
      allowDrained: Boolean(opts["allow-drained"]),
      allowEmpty: Boolean(opts["allow-empty"]),
      dedupeInherited: !opts["no-dedupe"],
    });
    console.log(JSON.stringify(res, null, 2));
    return true;
  }
  if (cmd === "unset") {
    const { scope, env } = splitTarget(pos[0]);
    const res = unsetKey({
      storeDir,
      scope,
      env,
      key: pos[1],
      identity: resolveIdentity(storeDir, opts.identity),
      force: Boolean(opts.force),
    });
    console.log(JSON.stringify(res, null, 2));
    return true;
  }
  if (cmd === "export-dotenv") {
    const { scope, env } = splitTarget(pos[0]);
    const res = exportDotenv({
      storeDir,
      scope,
      env,
      dotenvPath: resolve(pos[1]),
      identity: resolveIdentity(storeDir, opts.identity),
      includeInherited: Boolean(opts["include-inherited"]),
      overwrite: Boolean(opts.overwrite),
    });
    console.log(JSON.stringify(res, null, 2));
    return true;
  }
  if (cmd === "push-cf") {
    const { scope, env } = splitTarget(pos[0]);
    if (!opts.worker) throw new Error("--worker <name> is required");
    const onlyKeys = opts.only ? opts.only.split(",").map((s) => s.trim()).filter(Boolean) : [];
    const res = await pushCloudflareWorkerSecrets({
      storeDir,
      scope,
      env,
      worker: opts.worker,
      identity: resolveIdentity(storeDir, opts.identity),
      stripPrefix: opts["strip-prefix"] || "",
      onlyKeys,
      allowNew: Boolean(opts["allow-new"]),
      healthUrl: opts.health || "",
      dryRun: Boolean(opts["dry-run"]), bulk: Boolean(opts.bulk),
    });
    console.log(JSON.stringify(res, null, 2));
    return true;
  }
  return false;
}
