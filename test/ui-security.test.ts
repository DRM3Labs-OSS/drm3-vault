import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import http from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { seedDemoStore } from "../scripts/seed-demo.ts";
import { startUiServer } from "../lib/ui-server.ts";

function rawRequest({ port, method = "GET", path = "/", headers = {}, body = null }) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: "127.0.0.1", port, method, path, headers }, (res) => {
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, text: Buffer.concat(chunks).toString("utf8") }));
    });
    req.on("error", reject);
    if (body) req.write(body);
    req.end();
  });
}

test("localhost UI enforces Host header, session+CSRF, zero values in /api/tree, and role-gated reveal/set", async () => {
  const dir = mkdtempSync(join(tmpdir(), "vk-ui-"));
  const { storeDir, owner, contractor } = seedDemoStore(dir);
  const srv = await startUiServer({ storeDir, identity: owner, roleIdentities: { contractor }, idleMs: 0 });

  try {
    // 1. DNS rebinding Host attack blocked with 403
    const rebind = await rawRequest({ port: srv.port, headers: { Host: "evil.attacker.example:80" } });
    assert.equal(rebind.status, 403);
    assert.match(rebind.text, /dns_rebinding_blocked/);

    // 2. Unauthenticated /api/tree blocked with 401
    const unauth = await rawRequest({ port: srv.port, path: "/api/tree", headers: { Host: `127.0.0.1:${srv.port}` } });
    assert.equal(unauth.status, 401);

    // 3. Session bootstrap requires valid bootToken
    const badBoot = await rawRequest({
      port: srv.port,
      method: "POST",
      path: "/api/session",
      headers: { Host: `127.0.0.1:${srv.port}`, "Content-Type": "application/json" },
      body: JSON.stringify({ bootToken: "wrong" }),
    });
    assert.equal(badBoot.status, 403);

    const badAuth = await rawRequest({ port: srv.port, path: "/auth/wrong", headers: { Host: `127.0.0.1:${srv.port}` } });
    assert.equal(badAuth.status, 403);

    const authRedirect = await rawRequest({ port: srv.port, path: `/auth/${srv.bootToken}`, headers: { Host: `127.0.0.1:${srv.port}` } });
    assert.equal(authRedirect.status, 302);
    assert.equal(authRedirect.headers.location, "/");
    const redirectCookie = String(authRedirect.headers["set-cookie"][0]).split(";")[0];

    // Refresh / POST /api/session with vk_sid cookie and no bootToken succeeds
    const cookieSession = await rawRequest({
      port: srv.port,
      method: "POST",
      path: "/api/session",
      headers: { Host: `127.0.0.1:${srv.port}`, Cookie: redirectCookie, "Content-Type": "application/json" },
      body: "{}",
    });
    assert.equal(cookieSession.status, 200);
    assert.ok(JSON.parse(cookieSession.text).csrfToken);

    const boot = await rawRequest({
      port: srv.port,
      method: "POST",
      path: "/api/session",
      headers: { Host: `127.0.0.1:${srv.port}`, "Content-Type": "application/json" },
      body: JSON.stringify({ bootToken: srv.bootToken }),
    });
    assert.equal(boot.status, 200);
    assert.match(boot.headers["content-security-policy"], /default-src 'none'/);
    const cookie = String(boot.headers["set-cookie"][0]).split(";")[0];
    const { csrfToken } = JSON.parse(boot.text);

    // 4. Missing CSRF rejected with 403
    const noCsrf = await rawRequest({ port: srv.port, path: "/api/tree", headers: { Host: `127.0.0.1:${srv.port}`, Cookie: cookie } });
    assert.equal(noCsrf.status, 403);

    // 5. /api/tree carries zero raw secret values
    const treeRes = await rawRequest({
      port: srv.port,
      path: "/api/tree?env=prod&role=owner",
      headers: { Host: `127.0.0.1:${srv.port}`, Cookie: cookie, "X-VK-CSRF": csrfToken },
    });
    assert.equal(treeRes.status, 200);
    assert.ok(!treeRes.text.includes("SYNTH_CF_GLOBAL_KEY_0001"));
    assert.ok(!treeRes.text.includes("SYNTH_STRIPE_LIVE_KEY_0001"));
    assert.ok(treeRes.text.includes('"gaps":'), "the owner's tree carries each key's gaps");

    // 6. Agent view strips encrypted custody notes and blocks /api/reveal
    const agentTree = await rawRequest({
      port: srv.port,
      path: "/api/tree?env=prod&role=agent",
      headers: { Host: `127.0.0.1:${srv.port}`, Cookie: cookie, "X-VK-CSRF": csrfToken },
    });
    assert.ok(!agentTree.text.includes("Never serve to agents"));
    assert.ok(!agentTree.text.includes('"last_served"'), "an agent's tree carries no serve history");

    const agentReveal = await rawRequest({
      port: srv.port,
      method: "POST",
      path: "/api/reveal",
      headers: { Host: `127.0.0.1:${srv.port}`, Cookie: cookie, "X-VK-CSRF": csrfToken, "Content-Type": "application/json" },
      body: JSON.stringify({ role: "agent", scope: "platform", env: "prod", key: "CLOUDFLARE_API_TOKEN" }),
    });
    assert.equal(agentReveal.status, 403);

    // 7. Owner reveal succeeds for a single requested key; non-owner /api/set is refused 403
    const ownerReveal = await rawRequest({
      port: srv.port,
      method: "POST",
      path: "/api/reveal",
      headers: { Host: `127.0.0.1:${srv.port}`, Cookie: cookie, "X-VK-CSRF": csrfToken, "Content-Type": "application/json" },
      body: JSON.stringify({ role: "owner", scope: "platform", env: "prod", key: "CLOUDFLARE_API_KEY" }),
    });
    assert.equal(ownerReveal.status, 200);
    assert.equal(JSON.parse(ownerReveal.text).value, "SYNTH_CF_GLOBAL_KEY_0001");

    const contractorSet = await rawRequest({
      port: srv.port,
      method: "POST",
      path: "/api/set",
      headers: { Host: `127.0.0.1:${srv.port}`, Cookie: cookie, "X-VK-CSRF": csrfToken, "Content-Type": "application/json" },
      body: JSON.stringify({ role: "contractor", scope: "platform/workers/weather", env: "local", key: "X", value: "Y" }),
    });
    assert.equal(contractorSet.status, 403);

    // 8. All modular UI assets serve 200 with strict CSP and zero inline style= attributes
    for (const asset of ["/", "/style.css", "/card.js", "/keys-view.js", "/editor.js", "/app.js"]) {
      const r = await rawRequest({ port: srv.port, path: asset, headers: { Host: `127.0.0.1:${srv.port}` } });
      assert.equal(r.status, 200, `${asset} failed`);
      assert.match(r.headers["content-security-policy"], /style-src 'self'/);
      assert.ok(!/style\s*=|\.style\./i.test(r.text), `${asset} contains disallowed inline style under strict CSP`);
    }

    // 9. Inline value-only /api/set enforces shape regex and rotates secret while preserving existing metadata/notes
    const badShape = await rawRequest({
      port: srv.port,
      method: "POST",
      path: "/api/set",
      headers: { Host: `127.0.0.1:${srv.port}`, Cookie: cookie, "X-VK-CSRF": csrfToken, "Content-Type": "application/json" },
      body: JSON.stringify({ role: "owner", scope: "platform", env: "prod", key: "CLOUDFLARE_API_TOKEN", value: "SYNTH_ROTATED_999" }),
    });
    assert.equal(badShape.status, 400);
    assert.match(badShape.text, /shape_mismatch/);

    const inlineSet = await rawRequest({
      port: srv.port,
      method: "POST",
      path: "/api/set",
      headers: { Host: `127.0.0.1:${srv.port}`, Cookie: cookie, "X-VK-CSRF": csrfToken, "Content-Type": "application/json" },
      body: JSON.stringify({ role: "owner", scope: "platform", env: "prod", key: "CLOUDFLARE_API_TOKEN", value: "SYNTH_CF_DEPLOY_ROTATED_999" }),
    });
    assert.equal(inlineSet.status, 200);
    assert.ok(JSON.parse(inlineSet.text).fingerprint);

    const revRotated = await rawRequest({
      port: srv.port,
      method: "POST",
      path: "/api/reveal",
      headers: { Host: `127.0.0.1:${srv.port}`, Cookie: cookie, "X-VK-CSRF": csrfToken, "Content-Type": "application/json" },
      body: JSON.stringify({ role: "owner", scope: "platform", env: "prod", key: "CLOUDFLARE_API_TOKEN" }),
    });
    assert.equal(revRotated.status, 200);
    assert.equal(JSON.parse(revRotated.text).value, "SYNTH_CF_DEPLOY_ROTATED_999");

    const treeAfter = await rawRequest({
      port: srv.port,
      path: "/api/tree?env=prod&role=owner",
      headers: { Host: `127.0.0.1:${srv.port}`, Cookie: cookie, "X-VK-CSRF": csrfToken },
    });
    const platformNode = JSON.parse(treeAfter.text).nodes.find((n) => n.scope === "platform");
    const cfTok = platformNode.keys.find((k) => k.name === "CLOUDFLARE_API_TOKEN");
    assert.equal(cfTok.caller, "agent-ok");
    assert.equal(cfTok.tier, "deploy");
    assert.match(cfTok.desc, /Scoped Cloudflare/);
  } finally {
    await srv.close();
    rmSync(dir, { recursive: true, force: true });
  }
});
