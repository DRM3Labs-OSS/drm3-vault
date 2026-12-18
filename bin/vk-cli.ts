#!/usr/bin/env node
// DRM3 Vault CLI (`vk`) — zero-dependency hierarchical encrypted vault.
import { spawnSync } from "node:child_process";
import { chmodSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { isAgentEnvironment, requireTouchId } from "../lib/biometric.mjs";
import { openBrowserUrl } from "../lib/biometric-win.ts";
import { handleLifecycleCommand, keyMetaFromOpts, splitTarget } from "../lib/cli-ops.mjs";
import { generateIdentity, valueFingerprint } from "../lib/crypto.ts";
import { loadKeychainIdentity, storeKeychainIdentity } from "../lib/keychain.mjs";
import { resolveScope, verifyStore } from "../lib/resolve.mjs";
import { normalizeKeyEntry, readSchemaProjection, readScopeEnv, readVaultMeta, writeSchemaProjection, writeScopeEnv, writeVaultMeta } from "../lib/store.mjs";
import { auditStore, renderAudit } from "../lib/audit.ts";
import { handleHarvestCommand } from "../lib/cli-harvest.ts";
import { handleDeviceCommand } from "../lib/cli-device.ts";
import { handleRecoveryCommand } from "../lib/cli-recovery.ts";
import { handleWalletCommand } from "../lib/cli-wallet.ts";
import { recordServes } from "../lib/key-uses.ts";
import { startUiServer } from "../lib/ui-server.ts";

const BOOL_FLAGS = new Set([
  "--synthetic", "--dry-run", "--no-open", "--allow-drained", "--allow-empty", "--include-inherited", "--overwrite",
  "--no-dedupe", "--force", "--allow-new", "--json", "--all", "--help", "--bulk", "--keep",
]);

const resolveStore = (opts) => resolve(opts.store || process.env.VK_STORE || ".");

function parseArgs(argv) {
  const dash = argv.indexOf("--");
  const head = dash >= 0 ? argv.slice(0, dash) : argv;
  const passthrough = dash >= 0 ? argv.slice(dash + 1) : [];
  const [cmd, ...rest] = head;
  const opts = {};
  const pos = [];
  for (let i = 0; i < rest.length; i++) {
    const a = rest[i];
    if (a === "-h" || BOOL_FLAGS.has(a)) {
      opts[a === "-h" ? "help" : a.slice(2)] = true;
    } else if (a.startsWith("--")) {
      opts[a.slice(2)] = rest[++i];
    } else {
      pos.push(a);
    }
  }
  return { cmd, pos, opts, passthrough };
}

function resolveIdentity(storeDir, identityOpt) {
  if (identityOpt && identityOpt !== "keychain") {
    return JSON.parse(readFileSync(resolve(identityOpt), "utf8"));
  }
  const meta = readVaultMeta(storeDir);
  if (meta.keychain_service) {
    return loadKeychainIdentity(meta.keychain_service, "owner");
  }
  throw new Error("--identity <path> is required (store has no keychain_service)");
}

function cmdInit(opts) {
  const storeDir = resolve(opts.store || ".");
  const owner = generateIdentity("owner");
  const recovery = generateIdentity("recovery");
  const meta = {
    format: "drm3-vault-store/v1",
    synthetic: Boolean(opts.synthetic),
    min_recipients: 2,
    ...(opts.keychain ? { keychain_service: opts.keychain } : {}),
    envs: ["prod", "local"],
    recipients: [
      { id: owner.id, label: "Primary Owner", role: "owner", pub: owner.pub, rules: [{ prefix: "*", envs: ["*"] }] },
      { id: recovery.id, label: "Offline Recovery", role: "recovery", pub: recovery.pub, rules: [{ prefix: "*", envs: ["*"] }] },
    ],
  };
  writeVaultMeta(storeDir, meta);
  writeSchemaProjection(storeDir, owner);

  if (opts.keychain) {
    storeKeychainIdentity(opts.keychain, "owner", owner);
    storeKeychainIdentity(opts.keychain, "recovery", recovery);
    console.log(`Initialized Keychain-backed vault at ${storeDir} (service: ${opts.keychain})`);
    console.log(`Owner public:    ${owner.pub}`);
    console.log(`Recovery public: ${recovery.pub}`);
    console.log("Zero .key files written to disk.");
    return;
  }

  if (opts.synthetic) {
    const keysDir = join(storeDir, ".keys");
    mkdirSync(keysDir, { recursive: true });
    writeFileSync(join(keysDir, "owner.key"), JSON.stringify(owner, null, 2) + "\n", { mode: 0o600 });
    writeFileSync(join(keysDir, "recovery.key"), JSON.stringify(recovery, null, 2) + "\n", { mode: 0o600 });
    chmodSync(join(keysDir, "owner.key"), 0o600);
    console.log(`Initialized synthetic vault at ${storeDir} (keys saved under .keys/)`);
  } else {
    const outOwner = opts["identity-out"] ? resolve(opts["identity-out"]) : join(storeDir, ".keys", "owner.key");
    const outRec = join(resolve(outOwner, ".."), "recovery.key");
    mkdirSync(resolve(outOwner, ".."), { recursive: true });
    writeFileSync(outOwner, JSON.stringify(owner, null, 2) + "\n", { mode: 0o600 });
    writeFileSync(outRec, JSON.stringify(recovery, null, 2) + "\n", { mode: 0o600 });
    console.log(`Initialized vault at ${storeDir}\nOwner:    ${owner.pub} (${outOwner})\nRecovery: ${recovery.pub} (${outRec} — move offline!)`);
  }
}

function cmdDescribe(pos, opts) {
  const storeDir = resolveStore(opts);
  const schema = readSchemaProjection(storeDir);
  const scope = pos[0];
  if (!scope) return console.log(JSON.stringify(Object.keys(schema.scopes || {}), null, 2));
  const entry = schema.scopes?.[scope];
  if (!entry) throw new Error(`scope_not_found_in_schema: ${scope}`);
  console.log(JSON.stringify({ scope, ...entry }, null, 2));
}

function cmdSet(pos, opts) {
  const storeDir = resolveStore(opts);
  const { scope, env } = splitTarget(pos[0]);
  const key = pos[1];
  const identity = resolveIdentity(storeDir, opts.identity);
  const value = readFileSync(0, "utf8").replace(/\r?\n$/, "");
  const existing = readScopeEnv(storeDir, scope, env, identity) || { scope_note: "", keys: {} };
  const nextKeys = { ...(existing.keys || {}) };
  const prev = nextKeys[key] || null;
  const nowIso = new Date().toISOString();
  const fp = valueFingerprint(key, value);
  const history = [...(prev?.history || []), { at: nowIso, action: prev ? "updated" : "created", fingerprint: fp, summary: opts.summary || (prev ? "Set via vk set" : "Created via vk set") }];
  nextKeys[key] = normalizeKeyEntry({ value, history, ...keyMetaFromOpts(opts) }, prev, nowIso);
  writeScopeEnv(storeDir, scope, env, { scope_note: existing.scope_note || "", keys: nextKeys });
  writeSchemaProjection(storeDir, identity);
  console.log(`Saved ${key} in ${scope}:${env} (fp: ${fp})`);
}

function cmdRun(pos, opts, passthrough) {
  if (!passthrough.length) throw new Error("missing command after --");
  const storeDir = resolveStore(opts);
  const { scope, env } = splitTarget(pos[0]);
  const identity = resolveIdentity(storeDir, opts.identity);
  const agentEnv = isAgentEnvironment(process.env);
  const caller = agentEnv ? "agent" : (opts.caller || "human");
  if (caller === "ci" && (!opts.identity || opts.identity === "keychain" || process.stdin?.isTTY)) {
    throw new Error("ci_requires_headless_identity: --caller ci requires --identity <file> and no interactive TTY");
  }
  const requested = (opts.keys || "").split(",").map((s) => s.trim()).filter(Boolean);
  if (!requested.length) throw new Error("--keys K1,K2 is required");

  let touchIdApproved = false;
  const meta = readVaultMeta(storeDir);
  if (!agentEnv && caller === "human") {
    const check = resolveScope({ storeDir, scope, env, identity, caller: "human" });
    const needsTouchId = check.keys.some((k) => requested.includes(k.name) && k.tier === "spend");
    if (needsTouchId && !meta.synthetic) {
      const auth = requireTouchId(`release spend key(s) for ${scope}:${env}`);
      if (!auth.ok) throw new Error(`touch_id_refused: ${auth.error}`);
      touchIdApproved = true;
    }
  }

  const resolved = resolveScope({ storeDir, scope, env, identity, caller, touchIdApproved });
  const keyMap = new Map(resolved.keys.map((k) => [k.name, k]));
  const withheldMap = new Map(resolved.withheld.map((w) => [w.name, w]));
  const childEnv = { ...process.env };
  for (const name of requested) {
    if (withheldMap.has(name)) throw new Error(`policy_withheld: ${name} (${withheldMap.get(name).reason})`);
    if (!keyMap.has(name)) throw new Error(`key_not_found: ${name} in ${scope}:${env}`);
    childEnv[name] = keyMap.get(name).value;
  }

  recordServes(new Map(requested.map((n) => [n, keyMap.get(n).definedAt])), { program: passthrough[0], where: process.cwd(), caller });
  const res = spawnSync(passthrough[0], passthrough.slice(1), { stdio: "inherit", env: childEnv });
  process.exitCode = res.status ?? 1;
}

async function cmdUi(opts) {
  const storeDir = resolveStore(opts);
  const meta = readVaultMeta(storeDir);
  if (!meta.synthetic) {
    const auth = requireTouchId("unlock the Inspector UI");
    if (!auth.ok) throw new Error(`touch_id_refused: ${auth.error}`);
  }
  const identity = resolveIdentity(storeDir, opts.identity);
  let contractor = null;
  try { contractor = JSON.parse(readFileSync(join(storeDir, ".keys", "contractor.key"), "utf8")); } catch {}
  const srv = await startUiServer({ storeDir, identity, roleIdentities: { contractor } });
  console.log(`DRM3 Vault UI listening on ${srv.url}`);
  if (!opts["no-open"]) openBrowserUrl(srv.url);
}

function printUsage(opts) {
  const lines = [
    "@drm3/vault (`vk`) — zero-dependency hierarchical encrypted vault",
    `Active store: ${resolveStore(opts)} (override with --store <dir> or VK_STORE)`,
    "",
    "Commands:",
    "  vk ui                         Unlock (Touch ID / Windows Hello / PAM) and open localhost Inspector UI",
    "  vk describe [scope]           List scopes or inspect read-only schema contract",
    "  vk inspect [KEY] [--env prod] Show provenance, owner, fingerprint, sync status",
    "  vk audit [--all] [--json]     Every key: purpose, issuer, holder, deployed, last served, rotated, gaps",
    "  vk set <scope:env> <KEY>      Create/update key value from stdin",
    "  vk meta <scope:env> <KEY>     Update desc, note, owner, tier, or caller",
    "  vk rotate <scope:env> <KEY>   Rotate key value from stdin with history log",
    "  vk push-cf <scope:env>        Push secrets to Cloudflare Worker (--worker <name>, --bulk for one change)",
    "  vk harvest-cf --worker <name> --scope <scope:env>  Seal a Worker's own secrets to the vault (public keys only)",
    "  vk recover <bundle|folder>... Take harvests into their scopes (human, one Touch ID for all); writes nothing to a Worker",
    "  vk wallet new <scope:env> <NAME>  Make an Ethereum wallet sealed to the vault (agent-safe; prints the address only)",
    "  vk recovery export [--keep]   Export offline recovery identity & remove from Keychain (human)",
    "  vk device init|add|remove|list Share one vault across Mac, Windows & Linux via Keychain join codes",
    "  vk verify                     Verify all encrypted envelopes & AAD bindings",
    "  vk run <scope:env> -- <cmd>   Inject requested keys (--keys K1,K2) into child",
  ];
  console.log(lines.join("\n"));
}

async function main() {
  const { cmd, pos, opts, passthrough } = parseArgs(process.argv.slice(2));
  if (!cmd || ["help", "--help", "-h"].includes(cmd) || opts.help) return printUsage(opts);
  const storeDir = resolveStore(opts);
  if (cmd === "init") return cmdInit(opts);
  if (cmd === "describe") return cmdDescribe(pos, opts);
  if (cmd === "set") return cmdSet(pos, opts);
  if (await handleLifecycleCommand({ cmd, pos, opts, storeDir, resolveIdentity })) return;
  if (await handleHarvestCommand({ cmd, pos, opts, storeDir, resolveIdentity })) return;
  if (await handleDeviceCommand({ cmd, pos, opts, storeDir, resolveIdentity })) return;
  if (await handleRecoveryCommand({ cmd, pos, opts, storeDir })) return;
  if (await handleWalletCommand({ cmd, pos, opts, storeDir })) return;
  if (cmd === "verify") {
    const res = verifyStore(storeDir, resolveIdentity(storeDir, opts.identity));
    console.log(JSON.stringify(res, null, 2));
    if (!res.ok) process.exitCode = 1;
    return;
  }
  if (cmd === "run") return cmdRun(pos, opts, passthrough);
  if (cmd === "audit") {
    const a = auditStore({ storeDir, env: opts.env || "prod", identity: resolveIdentity(storeDir, opts.identity) });
    console.log(opts.json ? JSON.stringify(a, null, 2) : renderAudit(a, Boolean(opts.all)));
    return;
  }
  if (cmd === "ui") return cmdUi(opts);
  console.error(`unknown command: ${cmd} (run \`vk --help\`)`);
  process.exitCode = 64;
}

main().catch((err) => {
  console.error(`vk: ${err.message}`);
  process.exitCode = 1;
});
