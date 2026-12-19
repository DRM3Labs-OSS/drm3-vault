import test from "node:test";
import assert from "node:assert/strict";
import { X509Certificate } from "node:crypto";
import { connect, createServer } from "node:tls";
import type { AddressInfo } from "node:net";
import { parseEgress } from "../lib/egress.ts";
import { createProxyCa, trustBundle } from "../lib/proxy-ca.ts";

/** A TLS handshake from a client that trusts only `caPem`, to a server presenting `certPem` for `host`. */
function handshake(caPem: string, keyPem: string, certPem: string, host: string): Promise<string> {
  return new Promise((done) => {
    const srv = createServer({ key: keyPem, cert: certPem }, (s) => s.end());
    srv.listen(0, "127.0.0.1", () => {
      const c = connect({ host: "127.0.0.1", port: (srv.address() as AddressInfo).port, servername: host, ca: [caPem] }, () => {
        c.destroy();
        srv.close();
        done("ok");
      });
      c.on("error", (err: NodeJS.ErrnoException) => {
        srv.close();
        done(`refused: ${err.code || err.message}`);
      });
    });
  });
}

test("the run's CA is a CA, holds no key material in its certificate, and signs leaves that chain to it", () => {
  const ca = createProxyCa(parseEgress(["api.synth.example", "*.edge.synth.example:8443"]));
  const caCert = new X509Certificate(ca.certPem);
  assert.equal(caCert.ca, true);
  assert.deepEqual(ca.permitted, ["api.synth.example", "edge.synth.example"]);
  assert.doesNotMatch(ca.certPem, /PRIVATE/);
  const leaf = new X509Certificate(ca.issue("api.synth.example"));
  assert.equal(leaf.ca, false);
  assert.equal(leaf.checkIssued(caCert), true);
  assert.equal(leaf.verify(caCert.publicKey), true);
  assert.equal(leaf.checkHost("api.synth.example"), "api.synth.example");
  assert.equal(leaf.subjectAltName, "DNS:api.synth.example");
  assert.ok(Date.parse(leaf.validTo) - Date.now() <= 24 * 3600_000 + 60_000, "a leaf lives a day at most");
  assert.equal(ca.issue("api.synth.example"), ca.issue("API.synth.example"), "a leaf is cached per host");
  assert.notEqual(createProxyCa(parseEgress(["api.synth.example"])).certPem, ca.certPem, "every run makes its own CA");
});

test("name constraints: a TLS client accepts a leaf for an allowed name and refuses one for any other name", async () => {
  const ca = createProxyCa(parseEgress(["api.synth.example", "*.edge.synth.example", "localhost:9443"]));
  assert.equal(await handshake(ca.certPem, ca.keyPem, ca.issue("api.synth.example"), "api.synth.example"), "ok");
  assert.equal(await handshake(ca.certPem, ca.keyPem, ca.issue("eu.edge.synth.example"), "eu.edge.synth.example"), "ok");
  assert.equal(await handshake(ca.certPem, ca.keyPem, ca.issue("localhost"), "localhost"), "ok");
  // A leaf the CA signs outside its subtrees (here, by calling issue directly) is refused by the client's validation,
  // so a copy of the run's CA certificate in a trust store vouches for no other site.
  assert.match(await handshake(ca.certPem, ca.keyPem, ca.issue("bank.example"), "bank.example"), /^refused/);
  assert.match(await handshake(ca.certPem, ca.keyPem, ca.issue("synth.example"), "synth.example"), /^refused/);
});

test("a CA needs at least one host, and the trust bundle keeps the roots the child had and adds the run's CA", () => {
  assert.throws(() => createProxyCa([]), /proxy_ca_no_hosts/);
  const ca = createProxyCa(parseEgress(["api.synth.example"]));
  const bundle = trustBundle(ca.certPem);
  assert.ok(bundle.endsWith(ca.certPem));
  assert.ok((bundle.match(/BEGIN CERTIFICATE/g) || []).length > 100, "the bundled roots are kept");
});
