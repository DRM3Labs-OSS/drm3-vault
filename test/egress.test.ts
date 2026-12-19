import test from "node:test";
import assert from "node:assert/strict";
import { hostAllowed, mintPhantom, parseEgress, parseEgressRule, phantomsIn, redactValues, swapRequest, assertHeaderSafe, type Phantom } from "../lib/egress.ts";

const A: Phantom = { name: "SYNTH_A_TOKEN", token: mintPhantom(), value: "SYNTH_VALUE_A+/=", rules: parseEgress(["api.synth.example"]) };
const B: Phantom = { name: "SYNTH_B_TOKEN", token: mintPhantom(), value: "SYNTH_VALUE_B", rules: parseEgress(["*.other.example:8443"]) };
const byToken = new Map([A, B].map((p) => [p.token, p]));

test("an egress entry parses to a host rule, and anything that is not a host name is refused", () => {
  assert.deepEqual(parseEgressRule("API.Synth.Example."), { host: "api.synth.example", wildcard: false, port: 443 });
  assert.deepEqual(parseEgressRule("api.synth.example:8443"), { host: "api.synth.example", wildcard: false, port: 8443 });
  assert.deepEqual(parseEgressRule("https://api.synth.example/"), { host: "api.synth.example", wildcard: false, port: 443 });
  assert.deepEqual(parseEgressRule("*.synth.example"), { host: "synth.example", wildcard: true, port: 443 });
  assert.deepEqual(parseEgressRule("localhost:9443"), { host: "localhost", wildcard: false, port: 9443 });
  for (const bad of ["http://api.synth.example", "api.synth.example/v1", "203.0.113.7", "[::1]", "*.com", "intranet", "a b.example", "user@api.synth.example", "api.synth.example:0", "api.synth.example:70000", ""]) {
    assert.throws(() => parseEgressRule(bad), /invalid_egress_entry/, bad);
  }
});

test("a rule matches its host and port only; a wildcard matches names below its host, never the host itself", () => {
  assert.equal(hostAllowed(A.rules, "api.synth.example", 443), true);
  assert.equal(hostAllowed(A.rules, "API.SYNTH.EXAMPLE.", 443), true);
  assert.equal(hostAllowed(A.rules, "api.synth.example", 8443), false);
  assert.equal(hostAllowed(A.rules, "evil.api.synth.example", 443), false);
  assert.equal(hostAllowed(A.rules, "api.synth.example.evil.example", 443), false);
  assert.equal(hostAllowed(B.rules, "eu.other.example", 8443), true);
  assert.equal(hostAllowed(B.rules, "a.b.other.example", 8443), true);
  assert.equal(hostAllowed(B.rules, "other.example", 8443), false);
  assert.equal(hostAllowed(B.rules, "notother.example", 8443), false);
});

test("a phantom is 256 random bits behind a fixed prefix, never the value and never repeated", () => {
  const seen = new Set(Array.from({ length: 200 }, () => mintPhantom()));
  assert.equal(seen.size, 200);
  for (const t of seen) assert.match(t, /^vkph_[A-Za-z0-9_-]{43}$/);
});

test("a request to an allowed host has its phantoms swapped in the target, a bearer header and Basic credentials", () => {
  const basic = Buffer.from(`${A.token}:`).toString("base64");
  const s = swapRequest(
    {
      target: `/v1/items?key=${A.token}&n=1`,
      rawHeaders: ["Host", "api.synth.example", "Authorization", `Bearer ${A.token}`, "X-Alt-Auth", `Basic ${basic}`, "X-Plain", "no phantom here"],
    },
    byToken,
    "api.synth.example",
    443,
  );
  assert.deepEqual(s.refused, []);
  assert.deepEqual(s.used, ["SYNTH_A_TOKEN"]);
  assert.equal(s.target, `/v1/items?key=${encodeURIComponent(A.value)}&n=1`);
  assert.equal(s.rawHeaders[3], `Bearer ${A.value}`);
  assert.equal(s.rawHeaders[5], `Basic ${basic}`, "only Authorization carries Basic credentials that are opened");
  assert.equal(s.rawHeaders[7], "no phantom here");

  const auth = swapRequest({ target: "/", rawHeaders: ["Authorization", `Basic ${basic}`] }, byToken, "api.synth.example", 443);
  assert.equal(Buffer.from(auth.rawHeaders[1].slice(6), "base64").toString(), `${A.value}:`);
});

test("a phantom bound for a host outside its own list is refused and left in place, even beside an allowed one", () => {
  const s = swapRequest({ target: "/", rawHeaders: ["Authorization", `Bearer ${A.token}`, "X-Other", B.token] }, byToken, "api.synth.example", 443);
  assert.deepEqual(s.refused, ["SYNTH_B_TOKEN"]);
  assert.equal(s.rawHeaders[3], B.token);
  assert.equal(phantomsIn({ target: `/x?a=${A.token}`, rawHeaders: ["X", B.token] }, byToken).sort().join(), "SYNTH_A_TOKEN,SYNTH_B_TOKEN");
  const stranger = mintPhantom();
  assert.deepEqual(swapRequest({ target: `/${stranger}`, rawHeaders: [] }, byToken, "api.synth.example", 443), { target: `/${stranger}`, rawHeaders: [], used: [], refused: [] });
});

test("a response header that repeats a value gets the phantom back; a value with a line break is refused before a run", () => {
  const out = redactValues(["X-Echo", `Bearer ${A.value}`, "Content-Type", "application/json"], [A, B]);
  assert.deepEqual(out, ["X-Echo", `Bearer ${A.token}`, "Content-Type", "application/json"]);
  assert.throws(() => assertHeaderSafe("SYNTH_X", "SYNTH\r\nX-Injected: 1"), /proxy_value_unsafe/);
  assert.doesNotThrow(() => assertHeaderSafe("SYNTH_X", "SYNTH_PLAIN"));
});
