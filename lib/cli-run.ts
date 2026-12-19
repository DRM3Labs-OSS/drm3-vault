// `vk run <scope:env> --keys A,B [--proxy] -- <cmd>`: resolve the keys under the caller's policy and start a command
// with them. A key with an egress list is served as a phantom, never its value, when the run asks for `--proxy` and
// always in an agent session; the egress proxy (lib/egress-proxy.ts) puts the value into requests to that key's
// hosts. Owns: the run's policy checks, the child's environment and its lifetime. Does not own: the swap.
import { spawn, spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { constants, tmpdir } from "node:os";
import { join } from "node:path";
import { isAgentEnvironment, requireTouchId } from "./biometric.ts";
import { splitTarget } from "./cli-ops.ts";
import { assertHeaderSafe, mintPhantom, parseEgress, type Phantom } from "./egress.ts";
import { startEgressProxy, type ProxyEvent } from "./egress-proxy.ts";
import { recordServes } from "./key-uses.ts";
import { trustBundle } from "./proxy-ca.ts";
import { resolveScope } from "./resolve.ts";
import { readVaultMeta } from "./store.ts";

type Served = { name: string; value: string; egress?: string[]; definedAt: string; tier?: string };

/** Every proxy variable the common HTTP clients read; NO_PROXY is removed so no allowed host is reached around it. */
const PROXY_VARS = ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"];
/** Trust variables, each pointed at the bundle (the roots the child had, then the run's CA). */
const TRUST_VARS = ["NODE_EXTRA_CA_CERTS", "SSL_CERT_FILE", "CURL_CA_BUNDLE", "REQUESTS_CA_BUNDLE"];

export async function cmdRun({ pos, opts, passthrough, storeDir, resolveIdentity }): Promise<void> {
  if (!passthrough.length) throw new Error("missing command after --");
  const { scope, env } = splitTarget(pos[0]);
  const identity = resolveIdentity(storeDir, opts.identity);
  const agentEnv = isAgentEnvironment(process.env);
  const caller = agentEnv ? "agent" : (opts.caller || "human");
  if (caller === "ci" && (!opts.identity || opts.identity === "keychain" || process.stdin?.isTTY)) {
    throw new Error("ci_requires_headless_identity: --caller ci requires --identity <file> and no interactive TTY");
  }
  const requested = String(opts.keys || "").split(",").map((s) => s.trim()).filter(Boolean);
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
  const keyMap = new Map<string, Served>(resolved.keys.map((k) => [k.name, k as Served]));
  const withheldMap = new Map(resolved.withheld.map((w) => [w.name, w]));
  for (const name of requested) {
    if (withheldMap.has(name)) throw new Error(`policy_withheld: ${name} (${withheldMap.get(name).reason})`);
    if (!keyMap.has(name)) throw new Error(`key_not_found: ${name} in ${scope}:${env}`);
  }

  // A key's egress list comes from the opened envelope, like its caller and tier, never from schema.json.
  const guarded = requested.filter((n) => (keyMap.get(n)!.egress || []).length > 0);
  const bare = requested.filter((n) => !guarded.includes(n));
  if (opts.proxy && bare.length) {
    throw new Error(`proxy_key_without_egress: ${bare.join(", ")} has no egress list; give it one (vk meta <scope:env> <KEY> --egress host) or run without --proxy`);
  }
  const useProxy = Boolean(opts.proxy) || (caller === "agent" && guarded.length > 0);
  const phantoms: Phantom[] = useProxy
    ? guarded.map((name) => {
        const k = keyMap.get(name)!;
        assertHeaderSafe(name, k.value);
        return { name, token: mintPhantom(), value: k.value, rules: parseEgress(k.egress) };
      })
    : [];

  const childEnv: NodeJS.ProcessEnv = { ...process.env };
  for (const name of requested) childEnv[name] = keyMap.get(name)!.value;
  const program = passthrough[0];
  const where = process.cwd();
  const proxiedNames = new Set(phantoms.map((p) => p.name));
  const definedAt = (names: string[]) => new Map(names.map((n) => [n, keyMap.get(n)!.definedAt]));
  recordServes(definedAt(requested.filter((n) => !proxiedNames.has(n))), { program, where, caller });
  if (!useProxy) {
    const res = spawnSync(program, passthrough.slice(1), { stdio: "inherit", env: childEnv });
    process.exitCode = res.status ?? 1;
    return;
  }
  recordServes(definedAt([...proxiedNames]), { program, where, caller, via: "proxy" });
  if (!opts.proxy) process.stderr.write(`vk: agent session: ${[...proxiedNames].join(", ")} served as stand-ins through the egress proxy\n`);
  process.exitCode = await runProxied(phantoms, childEnv, program, passthrough.slice(1));
}

function reportRefusal(e: ProxyEvent): void {
  if (e.kind !== "refused") return;
  const what = e.keys.length ? e.keys.join(", ") : "a request";
  process.stderr.write(`vk: egress proxy refused ${what} to ${e.host}:${e.port} (${e.reason})\n`);
}

/** Start the proxy, point the child at it with phantoms in place of the values, wait for the child, tear it all down. */
export async function runProxied(phantoms: Phantom[], childEnv: NodeJS.ProcessEnv, program: string, args: string[]): Promise<number> {
  const proxy = await startEgressProxy({ phantoms, onEvent: reportRefusal });
  const dir = mkdtempSync(join(tmpdir(), "vk-proxy-"));
  const signals: Array<[NodeJS.Signals, () => void]> = [];
  try {
    const caFile = join(dir, "proxy-ca.pem");
    const bundleFile = join(dir, "trust-bundle.pem");
    writeFileSync(caFile, proxy.caPem, { mode: 0o600 });
    writeFileSync(bundleFile, trustBundle(proxy.caPem), { mode: 0o600 });
    for (const p of phantoms) childEnv[p.name] = p.token;
    for (const v of PROXY_VARS) childEnv[v] = proxy.url;
    for (const v of TRUST_VARS) childEnv[v] = bundleFile;
    delete childEnv.NO_PROXY;
    delete childEnv.no_proxy;
    childEnv.NODE_USE_ENV_PROXY = "1";
    childEnv.VK_PROXY_CA = caFile;

    const child = spawn(program, args, { stdio: "inherit", env: childEnv });
    // Ctrl-C reaches the child from the terminal; a TERM or HUP sent to vk alone is passed on.
    signals.push(["SIGINT", () => {}], ["SIGTERM", () => child.kill("SIGTERM")], ["SIGHUP", () => child.kill("SIGHUP")]);
    for (const [s, h] of signals) process.on(s, h);
    return await new Promise<number>((done) => {
      child.once("error", (err: NodeJS.ErrnoException) => {
        process.stderr.write(`vk: ${program}: ${err.code || err.message}\n`);
        done(127);
      });
      child.once("close", (code, signal) => done(code ?? (signal ? 128 + (constants.signals[signal] || 0) : 1)));
    });
  } finally {
    for (const [s, h] of signals) process.off(s, h);
    await proxy.close();
    rmSync(dir, { recursive: true, force: true });
    if (proxy.stats.refused) process.stderr.write(`vk: egress proxy refused ${proxy.stats.refused} request(s); no value was sent in them\n`);
  }
}
