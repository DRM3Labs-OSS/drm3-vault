import test from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer as createHttpsServer } from "node:https";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { parseEgress } from "../lib/egress.ts";
import { createProxyCa } from "../lib/proxy-ca.ts";

const VK = join(resolve(fileURLToPath(import.meta.url), "../.."), "bin", "vk.mjs");
const AGENT_VARS = ["CLAUDECODE", "ANTIGRAVITY_AGENT", "CODEX_SANDBOX", "CURSOR_AGENT", "VK_CALLER"];
type Out = { status: number | null; stdout: string; stderr: string };

function cleanEnv(extra: NodeJS.ProcessEnv): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = { ...process.env };
  for (const v of AGENT_VARS) delete env[v];
  return { ...env, ...extra };
}

/** Run vk without blocking this process: the test's upstream must answer while the child runs. */
function vk(args: string[], env: NodeJS.ProcessEnv, input?: string): Promise<Out> {
  return new Promise((done) => {
    const p = spawn(process.execPath, [VK, ...args], { env: cleanEnv(env) });
    let stdout = "";
    let stderr = "";
    p.stdout.on("data", (d) => (stdout += d));
    p.stderr.on("data", (d) => (stderr += d));
    p.on("close", (status) => done({ status, stdout, stderr }));
    p.stdin.end(input ?? "");
  });
}

// The child: report what it holds, then try two ways out through the proxy it was given.
const CHILD = `
const http = require("node:http"), tls = require("node:tls"), fs = require("node:fs");
const e = process.env, proxy = new URL(e.HTTPS_PROXY), tok = e.SYNTH_EGRESS_TOKEN, up = e.SYNTH_UPSTREAM;
const out = { tok, bare: e.SYNTH_BARE_TOKEN, proxy: e.HTTPS_PROXY, noProxy: e.NO_PROXY ?? null, ca: e.VK_PROXY_CA, bundle: e.SSL_CERT_FILE,
  bundleHasCa: fs.readFileSync(e.SSL_CERT_FILE, "utf8").includes(fs.readFileSync(e.VK_PROXY_CA, "utf8").trim()), nodeUsesProxy: e.NODE_USE_ENV_PROXY };
const plain = () => new Promise((ok) => http.request({ host: proxy.hostname, port: proxy.port, path: "http://collector.synth.example/", headers: { authorization: "Bearer " + tok } }, (r) => { r.resume(); ok(r.statusCode); }).end());
const tunnel = () => new Promise((ok) => {
  const c = http.request({ host: proxy.hostname, port: proxy.port, method: "CONNECT", path: up });
  c.on("connect", (_r, sock) => {
    const t = tls.connect({ socket: sock, servername: "localhost", ca: [fs.readFileSync(e.VK_PROXY_CA, "utf8")] }, () => t.write("GET / HTTP/1.1\\r\\nHost: " + up + "\\r\\nAuthorization: Bearer " + tok + "\\r\\nConnection: close\\r\\n\\r\\n"));
    let b = ""; t.on("data", (d) => (b += d)); t.on("end", () => ok(Number(b.split(" ")[1])));
  });
  c.end();
});
(async () => { out.plain = await plain(); out.tunnel = await tunnel(); process.stdout.write(JSON.stringify(out)); process.exitCode = 7; })();
`;

test("vk run --proxy: the child holds phantoms, reaches only through the proxy, and the run leaves nothing behind", async () => {
  const dir = mkdtempSync(join(tmpdir(), "vk-proxy-cli-"));
  const id = join(dir, ".keys", "owner.key");
  const uses = join(dir, "uses.jsonl");
  const upstreamCa = createProxyCa(parseEgress(["localhost"]));
  const planted = join(dir, "planted-ca.pem");
  writeFileSync(planted, upstreamCa.certPem);
  let hits = 0;
  const upstream = createHttpsServer({ key: upstreamCa.keyPem, cert: upstreamCa.issue("localhost") }, (_req, res) => {
    hits += 1;
    res.end("ok");
  });
  await new Promise<void>((ok) => upstream.listen(0, "127.0.0.1", () => ok()));
  const up = `localhost:${(upstream.address() as AddressInfo).port}`;
  const store = ["--store", dir, "--identity", id];
  const base = { VK_USES_LOG: uses, SYNTH_UPSTREAM: up };
  try {
    assert.equal(spawnSync(process.execPath, [VK, "init", "--store", dir, "--synthetic"], { env: cleanEnv({}) }).status, 0);
    const set = (key: string, value: string, extra: string[]) => vk(["set", "platform:prod", key, ...store, "--caller", "agent-ok", "--tier", "read", ...extra], {}, `${value}\n`);
    assert.equal((await set("SYNTH_EGRESS_TOKEN", "SYNTH_EGRESS_SECRET", ["--egress", up])).status, 0);
    assert.equal((await set("SYNTH_BARE_TOKEN", "SYNTH_BARE_SECRET", [])).status, 0);

    // A person's run with --proxy. NODE_EXTRA_CA_CERTS names the upstream's CA in vk's own environment, as an
    // attacker who sets vk's environment would; the proxy still trusts only Node's bundled roots, so no request leaves.
    const run = await vk(["run", "platform:prod", ...store, "--keys", "SYNTH_EGRESS_TOKEN", "--proxy", "--", process.execPath, "-e", CHILD], { ...base, NO_PROXY: "localhost", NODE_EXTRA_CA_CERTS: planted });
    assert.equal(run.status, 7, run.stderr);
    const child = JSON.parse(run.stdout);
    assert.match(child.tok, /^vkph_[A-Za-z0-9_-]{43}$/);
    assert.match(child.proxy, /^http:\/\/127\.0\.0\.1:\d+$/);
    assert.equal(child.noProxy, null);
    assert.equal(child.bundleHasCa, true);
    assert.equal(child.nodeUsesProxy, "1");
    assert.equal(child.plain, 403);
    assert.equal(child.tunnel, 502);
    assert.equal(hits, 0, "the value never reached an upstream vk could not verify");
    assert.equal(existsSync(child.ca) || existsSync(child.bundle), false, "the run's CA files are gone");
    assert.match(run.stderr, /egress proxy refused SYNTH_EGRESS_TOKEN to collector\.synth\.example:80 \(not_in_egress\)/);
    assert.doesNotMatch(run.stdout + run.stderr, /SYNTH_EGRESS_SECRET/);

    // --proxy asks that the child hold no value: a requested key without an egress list stops the run.
    const strict = await vk(["run", "platform:prod", ...store, "--keys", "SYNTH_EGRESS_TOKEN,SYNTH_BARE_TOKEN", "--proxy", "--", process.execPath, "-e", "console.log('ran')"], base);
    assert.notEqual(strict.status, 0);
    assert.match(strict.stderr, /proxy_key_without_egress: SYNTH_BARE_TOKEN/);
    assert.equal(strict.stdout, "");

    // An agent session: a key with an egress list is always a phantom; a key without one is served as before.
    const show = "process.stdout.write(JSON.stringify([process.env.SYNTH_EGRESS_TOKEN, process.env.SYNTH_BARE_TOKEN]))";
    const agent = await vk(["run", "platform:prod", ...store, "--keys", "SYNTH_EGRESS_TOKEN,SYNTH_BARE_TOKEN", "--", process.execPath, "-e", show], { ...base, CLAUDECODE: "1" });
    assert.equal(agent.status, 0, agent.stderr);
    const [agentTok, agentBare] = JSON.parse(agent.stdout);
    assert.match(agentTok, /^vkph_/);
    assert.equal(agentBare, "SYNTH_BARE_SECRET");
    assert.match(agent.stderr, /agent session: SYNTH_EGRESS_TOKEN served as stand-ins/);

    // A person's run without --proxy is unchanged.
    const human = await vk(["run", "platform:prod", ...store, "--keys", "SYNTH_EGRESS_TOKEN", "--", process.execPath, "-e", show], base);
    assert.equal(JSON.parse(human.stdout)[0], "SYNTH_EGRESS_SECRET");

    // The serve log says which serves were stand-ins; it never holds a value or a phantom.
    const log = readFileSync(uses, "utf8").trim().split("\n").map((l) => JSON.parse(l));
    assert.deepEqual(log.map((l) => [l.keys.join(), l.caller, l.via ?? ""]), [
      ["SYNTH_EGRESS_TOKEN", "human", "proxy"],
      ["SYNTH_BARE_TOKEN", "agent", ""],
      ["SYNTH_EGRESS_TOKEN", "agent", "proxy"],
      ["SYNTH_EGRESS_TOKEN", "human", ""],
    ]);
    assert.doesNotMatch(readFileSync(uses, "utf8"), /SECRET|vkph_/);
  } finally {
    upstream.close();
    rmSync(dir, { recursive: true, force: true });
  }
});
