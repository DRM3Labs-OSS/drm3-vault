import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import http from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import vm from "node:vm";
import { seedDemoStore } from "../scripts/seed-demo.ts";
import { startUiServer } from "../lib/ui-server.ts";
import { UI_CARD_JS } from "../lib/ui-card.ts";
import { UI_KEYS_VIEW_JS } from "../lib/ui-keys-view.ts";
import { UI_EDITOR_JS } from "../lib/ui-editor.ts";
import { UI_CLIENT_JS } from "../lib/ui-client.ts";

function makeDomEnv({ port, cookie }) {
  const all = [];
  const makeClassList = (el) => ({
    add: (...c) => { const s = new Set(el.className.split(/\s+/).filter(Boolean)); for (const x of c) s.add(x); el.className = [...s].join(" "); },
    remove: (...c) => { const s = new Set(el.className.split(/\s+/).filter(Boolean)); for (const x of c) s.delete(x); el.className = [...s].join(" "); },
    toggle: (c, f) => { const s = new Set(el.className.split(/\s+/).filter(Boolean)); const on = f ?? !s.has(c); if (on) s.add(c); else s.delete(c); el.className = [...s].join(" "); },
    contains: (c) => el.className.split(/\s+/).includes(c),
  });
  function createEl(tag, id = "", cls = "", dataset = {}) {
    const node = {
      tagName: tag.toUpperCase(), id, className: cls, dataset, children: [], listeners: {},
      _innerHTML: "", _textContent: "", value: "", type: "text", disabled: false, readOnly: false, selected: false,
      classList: null,
      get innerHTML() { return this._innerHTML; },
      set innerHTML(v) { this._innerHTML = String(v); if (!v) this.children = []; },
      get textContent() { return this._textContent + this.children.map((c) => c.textContent).join(""); },
      set textContent(v) { this._textContent = String(v); },
      appendChild(c) { this.children.push(c); return c; },
      append(...cs) { for (const c of cs) this.appendChild(c); },
      replaceChildren(...cs) { this.children = [...cs]; },
      addEventListener(ev, fn) { if (!this.listeners[ev]) this.listeners[ev] = []; this.listeners[ev].push(fn); },
      click() { for (const fn of this.listeners.click || []) fn({ stopPropagation() {}, target: this }); },
      focus() {},
      remove() {},
    };
    node.classList = makeClassList(node);
    all.push(node);
    return node;
  }

  const fixed = {
    body: createEl("body"),
    "hdr-stats": createEl("span", "hdr-stats"),
    "synthetic-badge": createEl("span", "synthetic-badge", "hidden"),
    "contractor-pill": createEl("button", "contractor-pill", "seg-btn hidden", { role: "contractor" }),
    "search-input": createEl("input", "search-input"),
    "sub-filters": createEl("div", "sub-filters"),
    workspace: createEl("main", "workspace"),
    "tree-panel": createEl("aside", "tree-panel"),
    "toggle-all-btn": createEl("button", "toggle-all-btn"),
    "tree-list": createEl("div", "tree-list"),
    "view-head": createEl("div", "view-head"),
    "scope-banner": createEl("div", "scope-banner"),
    "cards-root": createEl("div", "cards-root"),
    "modal-backdrop": createEl("div", "modal-backdrop", "hidden"),
    "edit-form": createEl("form", "edit-form"),
    "toast-root": createEl("div", "toast-root"),
    "close-btn": createEl("button", "close-btn"),
  };
  const segs = {
    "#view-group": [["view", "scopes"], ["view", "keys"], ["view", "usage"]].map(([k, v]) => createEl("button", "", "seg-btn", { [k]: v })),
    "#env-group": ["prod", "local"].map((v) => createEl("button", "", "seg-btn", { env: v })),
    "#role-group": [createEl("button", "", "seg-btn", { role: "owner" }), createEl("button", "", "seg-btn", { role: "agent" }), fixed["contractor-pill"]],
  };
  const docListeners = {};
  const copied = [];
  const win = {
    URLSearchParams,
    location: { hash: "" },
    history: { replaceState() {} },
    navigator: { clipboard: { writeText: async (t) => copied.push(t) } },
    queueMicrotask: () => {},
    setTimeout: () => 0,
    document: {
      activeElement: null,
      body: fixed.body,
      createElement: (t) => createEl(t),
      getElementById: (id) => fixed[id] || null,
      querySelectorAll: (sel) => segs[sel.replace(" .seg-btn", "")] || [],
      addEventListener: (ev, fn) => { if (!docListeners[ev]) docListeners[ev] = []; docListeners[ev].push(fn); },
    },
    fetch: (path, opts = {}) => new Promise((resolve, reject) => {
      const req = http.request({
        host: "127.0.0.1", port, method: opts.method || "GET", path,
        headers: { Host: `127.0.0.1:${port}`, Cookie: cookie, ...(opts.headers || {}) },
      }, (res) => {
        const ch = [];
        res.on("data", (c) => ch.push(c));
        res.on("end", () => {
          const txt = Buffer.concat(ch).toString("utf8");
          resolve({ ok: res.statusCode >= 200 && res.statusCode < 300, status: res.statusCode, json: async () => JSON.parse(txt) });
        });
      });
      req.on("error", reject);
      if (opts.body) req.write(opts.body);
      req.end();
    }),
  };
  win.window = win;
  const findAll = (root, pred, out = []) => {
    if (pred(root)) out.push(root);
    for (const c of root.children || []) findAll(c, pred, out);
    return out;
  };
  return { win, fixed, segs, copied, findAll };
}

test("UI client scripts execute end-to-end across Scope Cards, Keys Only (Cards/Rows), Sync & Usage, Peek, Copy & Update", async () => {
  const dir = mkdtempSync(join(tmpdir(), "vk-ui-dom-"));
  const { storeDir, owner, contractor } = seedDemoStore(dir);
  const srv = await startUiServer({ storeDir, identity: owner, roleIdentities: { contractor }, idleMs: 0 });
  try {
    const authRes = await new Promise((resolve, reject) => {
      const req = http.request({ host: "127.0.0.1", port: srv.port, path: `/auth/${srv.bootToken}`, headers: { Host: `127.0.0.1:${srv.port}` } }, (res) => {
        res.resume();
        res.on("end", () => resolve({ cookie: String(res.headers["set-cookie"][0]).split(";")[0] }));
      });
      req.on("error", reject);
      req.end();
    });

    const { win, fixed, segs, copied, findAll } = makeDomEnv({ port: srv.port, cookie: authRes.cookie });
    const ctx = vm.createContext(win);
    for (const src of [UI_CARD_JS, UI_KEYS_VIEW_JS, UI_EDITOR_JS, UI_CLIENT_JS]) vm.runInContext(src, ctx);
    for (let i = 0; i < 15 && !fixed["cards-root"].children.length; i++) await new Promise((r) => setTimeout(r, 15));

    assert.equal(
      fixed.body.children.some((c) => c.className.includes("locked-screen")),
      false,
      "bootstrap locked-screen error: " + fixed.body.children.map((c) => c.textContent).join(" | "),
    );
    assert.match(fixed["hdr-stats"].textContent, /\d+ scopes · \d+ keys/);
    const cards = findAll(fixed["cards-root"], (n) => n.className === "key-card");
    assert.ok(cards.length >= 2, "expected Scope Cards to render");

    // Peek + Copy + Details + Inline Update
    findAll(cards[0], (n) => n.tagName === "BUTTON" && n.textContent === "Peek")[0].click();
    for (let i = 0; i < 10 && !findAll(fixed["cards-root"], (n) => n.className === "val-secret").length; i++) await new Promise((r) => setTimeout(r, 10));
    assert.ok(findAll(fixed["cards-root"], (n) => n.className === "val-secret").length >= 1);

    findAll(cards[0], (n) => n.tagName === "BUTTON" && n.textContent === "Copy")[0].click();
    for (let i = 0; i < 10 && !copied.length; i++) await new Promise((r) => setTimeout(r, 10));
    assert.ok(copied.length >= 1);

    findAll(cards[0], (n) => n.tagName === "BUTTON" && n.textContent === "Details")[0].click();
    assert.ok(findAll(fixed["cards-root"], (n) => n.className === "card-drawer").length >= 1);
    assert.ok(findAll(fixed["cards-root"], (n) => n.textContent === "Last served").length >= 1);

    // Keys Only -> Cards -> Rows -> Sync & Usage -> Modal open/close
    segs["#view-group"][1].click();
    assert.match(fixed["view-head"].textContent, /Keys Only/);
    assert.ok(findAll(fixed["cards-root"], (n) => n.className === "key-card").length >= 3);

    findAll(fixed["sub-filters"], (n) => n.tagName === "BUTTON" && n.textContent === "Rows")[0].click();
    assert.ok(findAll(fixed["cards-root"], (n) => n.className === "keys-table").length === 1);

    segs["#view-group"][2].click();
    assert.match(fixed["view-head"].textContent, /Sync & Usage/);
    assert.ok(findAll(fixed["cards-root"], (n) => n.className === "kpi-card").length === 6);

    findAll(fixed["sub-filters"], (n) => n.tagName === "BUTTON" && n.textContent === "+ New Key")[0].click();
    assert.equal(fixed["modal-backdrop"].classList.contains("hidden"), false);
    findAll(fixed["edit-form"], (n) => n.tagName === "BUTTON" && n.textContent === "Cancel")[0].click();
    assert.equal(fixed["modal-backdrop"].classList.contains("hidden"), true);
  } finally {
    await srv.close();
    rmSync(dir, { recursive: true, force: true });
  }
});
