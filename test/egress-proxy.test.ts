import test from "node:test";
import assert from "node:assert/strict";
import { request as httpRequest, type IncomingHttpHeaders } from "node:http";
import { createServer as createHttpsServer, request as httpsRequest } from "node:https";
import type { AddressInfo } from "node:net";
import { connect as tlsConnect } from "node:tls";
import { mintPhantom, parseEgress, type Phantom } from "../lib/egress.ts";
import { startEgressProxy, type EgressProxy, type ProxyEvent } from "../lib/egress-proxy.ts";
import { createProxyCa } from "../lib/proxy-ca.ts";

type Reply = { status: number; headers: IncomingHttpHeaders; body: string };
const SECRET = "SYNTH_UPSTREAM_SECRET_VALUE";

/** One GET through a CONNECT tunnel of the proxy, with TLS to whatever answers inside it. */
function viaTunnel(proxy: EgressProxy, authority: string, o: { path: string; headers: Record<string, string>; servername: string; ca: string; skipNameCheck?: boolean }): Promise<Reply> {
  return new Promise((done, fail) => {
    const req = httpRequest({ host: "127.0.0.1", port: proxy.port, method: "CONNECT", path: authority });
    req.on("connect", (res, socket) => {
      if (res.statusCode !== 200) return done({ status: res.statusCode || 0, headers: res.headers, body: "" });
      const tls = () => tlsConnect({ socket, servername: o.servername, ca: [o.ca], ...(o.skipNameCheck ? { checkServerIdentity: () => undefined } : {}) });
      const r = httpsRequest({ method: "GET", path: o.path, headers: o.headers, createConnection: tls }, (resp) => {
        let body = "";
        resp.on("data", (d) => (body += d));
        resp.on("end", () => done({ status: resp.statusCode || 0, headers: resp.headers, body }));
      });
      r.on("error", fail);
      r.end();
    });
    req.on("error", fail);
    req.end();
  });
}

/** One plain-HTTP request to the proxy, with any request target. */
function plain(proxy: EgressProxy, target: string, headers: Record<string, string>): Promise<Reply> {
  return new Promise((done, fail) => {
    const r = httpRequest({ host: "127.0.0.1", port: proxy.port, method: "GET", path: target, headers }, (resp) => {
      let body = "";
      resp.on("data", (d) => (body += d));
      resp.on("end", () => done({ status: resp.statusCode || 0, headers: resp.headers, body }));
    });
    r.on("error", fail);
    r.end();
  });
}

test("the egress proxy swaps a value in only for its own host over verified TLS and refuses every other way out", async () => {
  const upstreamCa = createProxyCa(parseEgress(["localhost"]));
  const seen: Array<{ url: string; auth: string }> = [];
  const upstream = createHttpsServer({ key: upstreamCa.keyPem, cert: upstreamCa.issue("localhost") }, (req, res) => {
    seen.push({ url: req.url || "", auth: String(req.headers.authorization || "") });
    res.writeHead(200, { "x-echo-auth": String(req.headers.authorization || ""), "content-type": "text/plain" });
    res.end("ok");
  });
  await new Promise<void>((ok) => upstream.listen(0, "127.0.0.1", () => ok()));
  const upPort = (upstream.address() as AddressInfo).port;
  const A: Phantom = { name: "SYNTH_A_TOKEN", token: mintPhantom(), value: SECRET, rules: parseEgress([`localhost:${upPort}`]) };
  const B: Phantom = { name: "SYNTH_B_TOKEN", token: mintPhantom(), value: "SYNTH_B_VALUE", rules: parseEgress(["other.synth.example"]) };
  const events: ProxyEvent[] = [];
  const proxy = await startEgressProxy({ phantoms: [A, B], upstreamCa: [upstreamCa.certPem], onEvent: (e) => events.push(e) });
  const bare = await startEgressProxy({ phantoms: [A] });
  const here = `localhost:${upPort}`;
  const tunnel = { servername: "localhost", ca: proxy.caPem };
  try {
    // 1. Allowed host: the upstream sees the value; the child sees only its phantom, even in an echoed header.
    const ok = await viaTunnel(proxy, here, { ...tunnel, path: `/v1?key=${A.token}`, headers: { host: here, authorization: `Bearer ${A.token}` } });
    assert.equal(ok.status, 200);
    assert.deepEqual(seen.at(-1), { url: `/v1?key=${SECRET}`, auth: `Bearer ${SECRET}` });
    assert.equal(ok.headers["x-echo-auth"], `Bearer ${A.token}`);
    assert.deepEqual(events.at(-1), { kind: "swapped", host: "localhost", port: upPort, keys: ["SYNTH_A_TOKEN"], reason: "allowed" });

    // 2. Another key's phantom to the same host: refused, nothing reaches the upstream.
    const before = seen.length;
    const other = await viaTunnel(proxy, here, { ...tunnel, path: "/", headers: { host: here, authorization: `Bearer ${B.token}` } });
    assert.equal(other.status, 403);
    assert.equal(other.headers["x-vk-proxy"], "refused");
    assert.equal(events.at(-1)?.reason, "not_in_egress");

    // 3. Domain fronting: a Host header or an SNI that names another site than the tunnel is refused.
    const fronted = await viaTunnel(proxy, here, { ...tunnel, path: "/", headers: { host: "other.synth.example", authorization: `Bearer ${A.token}` } });
    assert.equal(fronted.status, 421);
    const sni = await viaTunnel(proxy, here, { ...tunnel, servername: "other.synth.example", skipNameCheck: true, path: "/", headers: { host: here, authorization: `Bearer ${A.token}` } });
    assert.equal(sni.status, 421);
    assert.equal(events.at(-1)?.reason, "host_mismatch");

    // 4. Plain HTTP carrying a phantom never leaves, to the allowed host or any other; origin-form is not a proxy request.
    assert.equal((await plain(proxy, `http://${here}/`, { authorization: `Bearer ${A.token}` })).status, 403);
    assert.equal(events.at(-1)?.reason, "plaintext");
    assert.equal((await plain(proxy, `http://collector.synth.example/?k=${A.token}`, {})).status, 403);
    assert.equal(events.at(-1)?.reason, "not_in_egress");
    assert.equal((await plain(proxy, "/", { host: `127.0.0.1:${proxy.port}` })).status, 400);
    assert.equal(seen.length, before, "no refused request reached the upstream");

    // 5. A host in no list is a blind tunnel: the phantom arrives as a phantom and opens nothing.
    const blind = await viaTunnel(proxy, `127.0.0.1:${upPort}`, { servername: "localhost", ca: upstreamCa.certPem, path: "/", headers: { host: here, authorization: `Bearer ${A.token}` } });
    assert.equal(blind.status, 200);
    assert.equal(seen.at(-1)?.auth, `Bearer ${A.token}`);

    // 6. An upstream that does not verify against Node's bundled roots gets no request: the value never leaves.
    const count = seen.length;
    const unverified = await viaTunnel(bare, here, { servername: "localhost", ca: bare.caPem, path: "/", headers: { host: here, authorization: `Bearer ${A.token}` } });
    assert.equal(unverified.status, 502);
    assert.equal(seen.length, count);
    assert.equal(proxy.stats.refused, 5);
  } finally {
    await proxy.close();
    await bare.close();
    upstream.close();
  }
  await assert.rejects(plain(proxy, "http://collector.synth.example/", {}), /ECONNREFUSED/);
});
