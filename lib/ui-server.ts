// Hardened 127.0.0.1 ephemeral UI server: Host guard, fragment->cookie+CSRF, strict CSP, lazy reveal.
import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { createServer } from "node:http";
import { keyFacts, readServes } from "./audit.ts";
import { valueFingerprint } from "./crypto.ts";
import { resolveScope, whereUsed } from "./resolve.ts";
import { listScopes, normalizeKeyEntry, readScopeEnv, readScopeMeta, readVaultMeta, writeSchemaProjection, writeScopeEnv, writeScopeMeta } from "./store.ts";
import { UI_HTML } from "./ui-page.ts";
import { UI_CSS } from "./ui-styles.ts";
import { UI_CARD_JS } from "./ui-card.ts";
import { UI_KEYS_VIEW_JS } from "./ui-keys-view.ts";
import { UI_CLIENT_JS } from "./ui-client.ts";
import { UI_EDITOR_JS } from "./ui-editor.ts";

const CSP = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'";
function safeEq(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || !a || !b) return false;
  const ha = createHash("sha256").update(a, "utf8").digest();
  const hb = createHash("sha256").update(b, "utf8").digest();
  return timingSafeEqual(ha, hb);
}

function parseCookies(header = "") {
  const out = {};
  for (const part of String(header).split(";")) {
    const idx = part.indexOf("=");
    if (idx > 0) out[part.slice(0, idx).trim()] = part.slice(idx + 1).trim();
  }
  return out;
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on("data", (c) => { size += c.length; if (size > 256 * 1024) reject(new Error("body_too_large")); else chunks.push(c); });
    req.on("end", () => {
      try { resolve(chunks.length ? JSON.parse(Buffer.concat(chunks).toString("utf8")) : {}); }
      catch { reject(new Error("invalid_json")); }
    });
    req.on("error", reject);
  });
}

function send(res, status, contentType, body, extraHeaders = {}) {
  res.writeHead(status, {
    "Content-Type": contentType,
    "Content-Security-Policy": CSP,
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
    "Cache-Control": "no-store",
    ...extraHeaders,
  });
  res.end(body);
}

const sendJson = (res, status, obj, extra = {}) => send(res, status, "application/json; charset=utf-8", JSON.stringify(obj), extra);

function sanitizeKeyForRole(k, role, serves = []) {
  const base = {
    name: k.name, fingerprint: valueFingerprint(k.name, k.value), desc: k.desc, shape: k.shape,
    caller: k.caller, tier: k.tier, egress: k.egress, definedAt: k.definedAt, origin: k.origin, expiry_status: k.expiry_status, sync: k.sync,
  };
  if (role === "agent") return base;
  return {
    ...base, owner: k.owner || "", origin_source: k.origin_source || "", history_count: (k.history || []).length,
    note: k.note, override_note: k.override_note, issuer: k.issuer, expires_at: k.expires_at, updated_at: k.updated_at,
    ...keyFacts(k, serves), // last served, last rotated, gaps (owner and contractor only)
  };
}

/** Start the ephemeral localhost UI server. */
export async function startUiServer({ storeDir, identity, roleIdentities = {}, port = 0, host = "127.0.0.1", idleMs = 600_000 }) {
  const bootToken = randomBytes(32).toString("hex");
  const sessionId = randomBytes(32).toString("hex");
  const csrfToken = randomBytes(32).toString("hex");
  let actualPort = port;
  let idleTimer = null;

  const hasContractor = Boolean(roleIdentities.contractor);
  const pickIdentity = (role) => {
    if (role === "contractor") {
      if (!roleIdentities.contractor) throw new Error("contractor_role_unavailable");
      return roleIdentities.contractor;
    }
    return identity;
  };

  const server = createServer(async (req, res) => {
    const bump = () => {
      if (idleTimer) clearTimeout(idleTimer);
      if (idleMs > 0) idleTimer = setTimeout(() => server.close(), idleMs);
    };
    bump();

    const expectedHost = `${host}:${actualPort}`;
    if (!safeEq(String(req.headers.host || ""), expectedHost)) {
      return sendJson(res, 403, { error: "dns_rebinding_blocked" });
    }

    const url = new URL(req.url || "/", `http://${expectedHost}`);
    const sidCookie = parseCookies(req.headers.cookie).vk_sid || "";
    if (req.method === "GET" && url.pathname.startsWith("/auth/")) {
      if (!safeEq(url.pathname.slice(6), bootToken)) return sendJson(res, 403, { error: "invalid_boot_token" });
      res.writeHead(302, {
        Location: "/",
        "Set-Cookie": `vk_sid=${sessionId}; HttpOnly; SameSite=Strict; Path=/`,
        "Cache-Control": "no-store",
        "Referrer-Policy": "no-referrer",
      });
      return res.end();
    }
    if (req.method === "GET" && url.pathname === "/") return send(res, 200, "text/html; charset=utf-8", UI_HTML);
    if (req.method === "GET" && url.pathname === "/style.css") return send(res, 200, "text/css; charset=utf-8", UI_CSS);
    if (req.method === "GET" && url.pathname === "/card.js") return send(res, 200, "application/javascript; charset=utf-8", UI_CARD_JS);
    if (req.method === "GET" && url.pathname === "/keys-view.js") return send(res, 200, "application/javascript; charset=utf-8", UI_KEYS_VIEW_JS);
    if (req.method === "GET" && url.pathname === "/editor.js") return send(res, 200, "application/javascript; charset=utf-8", UI_EDITOR_JS);
    if (req.method === "GET" && url.pathname === "/app.js") return send(res, 200, "application/javascript; charset=utf-8", UI_CLIENT_JS);

    if (req.method === "POST" && url.pathname === "/api/session") {
      try {
        const body = await readJsonBody(req);
        if (!safeEq(sidCookie, sessionId) && !safeEq(String(body.bootToken || ""), bootToken)) {
          return sendJson(res, 403, { error: "invalid_boot_token" });
        }
        const meta = readVaultMeta(storeDir);
        return sendJson(res, 200, { ok: true, csrfToken, synthetic: Boolean(meta.synthetic), hasContractor, envs: meta.envs || ["prod", "local"] }, {
          "Set-Cookie": `vk_sid=${sessionId}; HttpOnly; SameSite=Strict; Path=/`,
        });
      } catch {
        return sendJson(res, 400, { error: "bad_request" });
      }
    }

    if (!url.pathname.startsWith("/api/")) return sendJson(res, 404, { error: "not_found" });

    if (!safeEq(sidCookie, sessionId)) return sendJson(res, 401, { error: "unauthorized_session" });
    if (!safeEq(String(req.headers["x-vk-csrf"] || ""), csrfToken)) return sendJson(res, 403, { error: "invalid_csrf_token" });

    if (req.method === "GET" && url.pathname === "/api/tree") {
      try {
        const env = url.searchParams.get("env") || "prod";
        const role = url.searchParams.get("role") || "owner";
        const caller = role === "agent" ? "agent" : "human";
        const activeId = pickIdentity(role);
        const scopes = listScopes(storeDir);
        const serves = role === "agent" ? [] : readServes();
        const nodes = scopes.map((scope) => {
          const r = resolveScope({ storeDir, scope, env, identity: activeId, caller });
          return {
            scope,
            desc: r.scopeDesc || readScopeMeta(storeDir, scope).desc || "",
            scopeNote: role === "agent" ? "" : r.scopeNote,
            targetLocked: r.targetLocked,
            lockedAncestors: r.lockedAncestors,
            keys: r.keys.map((k) => sanitizeKeyForRole(k, role, serves)),
            withheld: r.withheld,
          };
        });
        const usage = role === "contractor" ? {} : whereUsed({ storeDir, env, identity });
        return sendJson(res, 200, { ok: true, env, role, nodes, whereUsed: usage });
      } catch (err) {
        return sendJson(res, 403, { error: String(err?.message || "tree_failed") });
      }
    }

    if (req.method === "POST" && url.pathname === "/api/reveal") {
      try {
        const body = await readJsonBody(req);
        const role = String(body.role || "owner");
        if (role === "agent") return sendJson(res, 403, { error: "agent_cannot_reveal" });
        const r = resolveScope({ storeDir, scope: String(body.scope || ""), env: String(body.env || ""), identity: pickIdentity(role), caller: "human" });
        const found = r.keys.find((k) => k.name === body.key);
        if (!found) return sendJson(res, 403, { error: "key_not_accessible" });
        return sendJson(res, 200, { ok: true, key: found.name, value: found.value });
      } catch (err) {
        return sendJson(res, 400, { error: String(err?.message || "reveal_failed") });
      }
    }

    if (req.method === "POST" && url.pathname === "/api/set") {
      try {
        const body = await readJsonBody(req);
        if (String(body.role || "owner") !== "owner") return sendJson(res, 403, { error: "owner_role_required" });
        const { scope, env, scopeDesc, scopeNote, key } = body;
        if (scopeDesc !== undefined) writeScopeMeta(storeDir, scope, String(scopeDesc));
        const existing = readScopeEnv(storeDir, scope, env, identity) || { scope_note: "", keys: {} };
        const nextNote = scopeNote !== undefined ? String(scopeNote) : existing.scope_note || "";
        const nextKeys = { ...(existing.keys || {}) };
        let fingerprint = null;
        if (key) {
          const prev = nextKeys[key] || null;
          const nextVal = body.value !== undefined && body.value !== "" ? String(body.value) : prev?.value;
          const nowIso = new Date().toISOString();
          const fp = valueFingerprint(key, nextVal);
          fingerprint = fp;
          const rotated = Boolean(prev && body.value && body.value !== prev.value);
          const action = !prev ? "created" : (rotated ? "rotated" : "meta_updated");
          const entry = {
            at: nowIso,
            action,
            ...(rotated ? { prev_fingerprint: valueFingerprint(key, prev.value) } : {}),
            fingerprint: fp,
            summary: body.summary || (rotated ? "Updated value in vk ui" : "Edited in vk ui"),
          };
          const patch = { value: nextVal, history: [...(prev?.history || []), entry] };
          for (const f of ["desc", "shape", "caller", "tier", "note", "override_note", "owner", "origin_source", "issuer", "expires_at"]) {
            if (body[f] !== undefined) patch[f] = body[f];
          }
          if (body.egress !== undefined) {
            patch.egress = typeof body.egress === "string" ? body.egress.split(",").map((s) => s.trim()).filter(Boolean) : body.egress;
          }
          nextKeys[key] = normalizeKeyEntry(patch, prev, nowIso);
        }
        writeScopeEnv(storeDir, scope, env, { scope_note: nextNote, keys: nextKeys });
        writeSchemaProjection(storeDir, identity);
        return sendJson(res, 200, { ok: true, key: key || null, scope, env, fingerprint });
      } catch (err) {
        return sendJson(res, 400, { error: String(err?.message || "save_failed") });
      }
    }

    if (req.method === "POST" && url.pathname === "/api/close") {
      sendJson(res, 200, { ok: true });
      setImmediate(() => server.close());
      return;
    }

    return sendJson(res, 404, { error: "not_found" });
  });

  await new Promise((resolveListen, rejectListen) => {
    server.once("error", rejectListen);
    server.listen(port, host, () => {
      actualPort = server.address().port;
      resolveListen();
    });
  });

  if (idleMs > 0) idleTimer = setTimeout(() => server.close(), idleMs);
  server.on("close", () => { if (idleTimer) clearTimeout(idleTimer); });

  return {
    server,
    port: actualPort,
    url: `http://${host}:${actualPort}/auth/${bootToken}`,
    bootToken,
    close: () => new Promise((r) => server.close(() => r())),
  };
}
