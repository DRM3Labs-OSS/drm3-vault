// Main browser controller for DRM3 Vault Inspector (served at /app.js under strict CSP).

export const UI_CLIENT_JS = `(() => {
  const state = {
    csrfToken: "",
    hasContractor: false,
    role: "owner",
    env: "prod",
    view: "scopes",
    keysLayout: "cards",
    scopeFilter: "all",
    keyFilter: "all",
    nodes: [],
    whereUsed: {},
    selected: "",
    search: "",
    collapsed: new Set(),
    revealed: {},
    openDrawers: new Set(),
    inlineEdit: null,
  };

  function el(tag, cls, text) {
    const node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined) node.textContent = text;
    return node;
  }

  function toast(msg, isErr = false) {
    const root = document.getElementById("toast-root");
    const item = el("div", "toast" + (isErr ? " err" : ""), msg);
    root.appendChild(item);
    setTimeout(() => item.remove(), 2600);
  }

  async function api(path, opts = {}) {
    const headers = { ...(opts.headers || {}) };
    if (state.csrfToken) headers["X-VK-CSRF"] = state.csrfToken;
    if (opts.body && !headers["Content-Type"]) headers["Content-Type"] = "application/json";
    const res = await fetch(path, { ...opts, headers });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || ("HTTP " + res.status));
    return data;
  }

  async function bootstrap() {
    const hash = new URLSearchParams(location.hash.replace(/^#/, ""));
    const bootToken = hash.get("token") || "";
    if (bootToken) history.replaceState(null, "", "/");
    const sess = await api("/api/session", { method: "POST", body: JSON.stringify({ bootToken }) });
    state.csrfToken = sess.csrfToken;
    state.hasContractor = Boolean(sess.hasContractor);
    if (sess.synthetic) document.getElementById("synthetic-badge").classList.remove("hidden");
    if (state.hasContractor) document.getElementById("contractor-pill").classList.remove("hidden");
    await reload();
  }

  async function reload() {
    const data = await api("/api/tree?env=" + encodeURIComponent(state.env) + "&role=" + encodeURIComponent(state.role));
    state.nodes = data.nodes || [];
    state.whereUsed = data.whereUsed || {};
    if (!state.selected || !state.nodes.some((n) => n.scope === state.selected)) {
      state.selected = state.nodes[0]?.scope || "";
    }
    const uniqueCount = window.VKKeysView.collectUniqueKeys(state).length;
    document.getElementById("hdr-stats").textContent = state.nodes.length + " scopes · " + uniqueCount + " keys";
    render();
  }

  const hasChildren = (scope) => state.nodes.some((n) => n.scope.startsWith(scope + "/"));
  const jumpScope = (scope) => { state.view = "scopes"; state.selected = scope; state.inlineEdit = null; render(); };

  function isVisibleInTree(scope) {
    const parts = scope.split("/");
    for (let i = 1; i < parts.length; i++) {
      if (state.collapsed.has(parts.slice(0, i).join("/"))) return false;
    }
    const q = state.search.trim().toLowerCase();
    if (!q) return true;
    return state.nodes.some((n) => (n.scope === scope || n.scope.startsWith(scope + "/")) && (
      n.scope.toLowerCase().includes(q) || n.keys.some((k) => k.name.toLowerCase().includes(q) || (k.desc || "").toLowerCase().includes(q))
    ));
  }

  function renderTree() {
    const root = document.getElementById("tree-list");
    root.innerHTML = "";
    for (const node of state.nodes) {
      if (!isVisibleInTree(node.scope)) continue;
      const depth = Math.min(5, node.scope.split("/").length - 1);
      const row = el("div", "tree-row depth-" + depth + (node.scope === state.selected ? " selected" : ""));
      const left = el("div", "tree-left");
      if (hasChildren(node.scope)) {
        const caret = el("button", "tree-caret", state.collapsed.has(node.scope) ? "▸" : "▾");
        caret.type = "button";
        caret.addEventListener("click", (e) => {
          e.stopPropagation();
          if (state.collapsed.has(node.scope)) state.collapsed.delete(node.scope);
          else state.collapsed.add(node.scope);
          renderTree();
        });
        left.appendChild(caret);
      } else {
        left.appendChild(el("span", "tree-caret", "•"));
      }
      left.appendChild(el("span", "tree-name" + (node.targetLocked ? " locked" : ""), node.scope.split("/").pop()));
      row.append(left, el("span", "tree-count", node.targetLocked ? "locked" : String(node.keys.length)));
      row.addEventListener("click", () => { state.selected = node.scope; state.inlineEdit = null; render(); });
      root.appendChild(row);
    }
  }

  function makeSeg(items, current, onPick) {
    const grp = el("div", "seg-group");
    for (const [id, lbl] of items) {
      const b = el("button", "seg-btn" + (current === id ? " active" : ""), lbl);
      b.type = "button";
      b.addEventListener("click", () => onPick(id));
      grp.appendChild(b);
    }
    return grp;
  }

  function renderSubFilters() {
    const box = document.getElementById("sub-filters");
    box.innerHTML = "";
    if (state.view === "scopes") {
      box.appendChild(makeSeg([["all", "All"], ["local", "Defined Here"], ["inherited", "Inherited"], ["override", "Overrides"]], state.scopeFilter, (id) => { state.scopeFilter = id; render(); }));
    } else if (state.view === "keys") {
      box.append(
        makeSeg([["all", "All"], ["agent-ok", "Agent-OK"], ["human", "Human/Spend"], ["synced", "Synced"], ["drifted", "Drifted"], ["overrides", "Overrides"]], state.keyFilter, (id) => { state.keyFilter = id; render(); }),
        makeSeg([["cards", "Cards"], ["rows", "Rows"]], state.keysLayout, (id) => { state.keysLayout = id; render(); }),
      );
    }
    if (state.role === "owner") {
      const addBtn = el("button", "btn btn-primary", "+ New Key");
      addBtn.type = "button";
      addBtn.addEventListener("click", () => window.VKUiEditor.openModal(state, state.selected, null, el, api, reload, toast));
      box.appendChild(addBtn);
    }
  }

  function renderScopeCards() {
    const head = document.getElementById("view-head");
    const banner = document.getElementById("scope-banner");
    const root = document.getElementById("cards-root");
    head.innerHTML = ""; banner.innerHTML = ""; root.innerHTML = "";

    const node = state.nodes.find((n) => n.scope === state.selected);
    if (!node) return;
    head.appendChild(el("div", "view-title", node.scope.split("/").join(" / ") + " · " + state.env));
    const meta = el("div", "view-meta");
    meta.appendChild(el("span", "pill-tag", node.keys.length + " active"));
    if (node.withheld.length) meta.appendChild(el("span", "pill-tag tone-warn", node.withheld.length + " withheld"));
    head.appendChild(meta);

    if (node.desc || node.scopeNote) {
      banner.classList.remove("hidden");
      if (node.desc) banner.appendChild(el("span", "", node.desc));
      if (node.scopeNote) banner.appendChild(el("div", "banner-note", "Custody note: " + node.scopeNote));
    } else {
      banner.classList.add("hidden");
    }

    if (node.targetLocked) {
      root.appendChild(el("div", "empty-box", "Scope encrypted to other recipients — active role cannot decrypt."));
      return;
    }

    const q = state.search.trim().toLowerCase();
    const keys = node.keys.filter((k) => {
      if (state.scopeFilter !== "all" && k.origin?.type !== state.scopeFilter) return false;
      return !q || k.name.toLowerCase().includes(q) || (k.desc || "").toLowerCase().includes(q);
    });

    if (!keys.length) {
      root.appendChild(el("div", "empty-box", "No keys match in this scope."));
    } else {
      const grid = el("div", "card-grid");
      for (const k of keys) {
        grid.appendChild(window.VKCard.renderKeyCard({
          k, scopeName: node.scope, compact: false, scopeChipMode: false, usedCount: 0, state, el, api, reload, toast,
          rerender: render, onJumpScope: jumpScope,
          onOpenModal: (sc, keyObj) => window.VKUiEditor.openModal(state, sc, keyObj, el, api, reload, toast),
        }));
      }
      root.appendChild(grid);
    }

    if (node.withheld.length) {
      root.appendChild(el("div", "withheld-box", "Withheld (" + node.withheld.length + "): " + node.withheld.map((w) => w.name + " [" + w.reason + "]").join(", ")));
    }
  }

  function render() {
    document.querySelectorAll("#view-group .seg-btn").forEach((b) => b.classList.toggle("active", b.dataset.view === state.view));
    document.querySelectorAll("#env-group .seg-btn").forEach((b) => b.classList.toggle("active", b.dataset.env === state.env));
    document.querySelectorAll("#role-group .seg-btn").forEach((b) => b.classList.toggle("active", b.dataset.role === state.role));

    const ws = document.getElementById("workspace");
    const treePanel = document.getElementById("tree-panel");
    const showTree = state.view === "scopes";
    treePanel.classList.toggle("hidden", !showTree);
    ws.classList.toggle("full-width", !showTree);

    renderSubFilters();
    if (showTree) renderTree();
    if (state.view === "keys") {
      window.VKKeysView.renderKeysView({
        state, el, api, reload, toast, rerender: render, onJumpScope: jumpScope,
        onOpenModal: (sc, keyObj) => window.VKUiEditor.openModal(state, sc, keyObj, el, api, reload, toast),
      });
    } else if (state.view === "usage") {
      window.VKUiEditor.renderUsageView(state, el, jumpScope);
    } else {
      renderScopeCards();
    }
  }

  const bindSeg = (sel, key, clearReveal, fn) => document.querySelectorAll(sel + " .seg-btn").forEach((b) =>
    b.addEventListener("click", () => { state[key] = b.dataset[key]; if (clearReveal) state.revealed = {}; state.inlineEdit = null; fn(); }));
  bindSeg("#view-group", "view", false, render);
  bindSeg("#env-group", "env", true, reload);
  bindSeg("#role-group", "role", true, reload);
  document.getElementById("search-input").addEventListener("input", (e) => { state.search = e.target.value; render(); });
  document.getElementById("toggle-all-btn").addEventListener("click", () => {
    if (state.collapsed.size) state.collapsed.clear();
    else state.nodes.filter((n) => hasChildren(n.scope)).forEach((n) => state.collapsed.add(n.scope));
    document.getElementById("toggle-all-btn").textContent = state.collapsed.size ? "Expand" : "Collapse";
    renderTree();
  });
  document.getElementById("modal-backdrop").addEventListener("click", (e) => {
    if (e.target.id === "modal-backdrop") window.VKUiEditor.closeModal();
  });
  document.addEventListener("keydown", (e) => {
    if (e.key === "/" && !["INPUT", "TEXTAREA"].includes(document.activeElement?.tagName)) { e.preventDefault(); document.getElementById("search-input").focus(); }
    else if (e.key === "Escape") { window.VKUiEditor.closeModal(); if (state.inlineEdit) { state.inlineEdit = null; render(); } }
  });
  document.getElementById("close-btn").addEventListener("click", async () => {
    await api("/api/close", { method: "POST", body: "{}" });
    document.body.replaceChildren(el("div", "locked-screen", "DRM3 Vault locked and localhost UI closed."));
  });

  bootstrap().catch((err) => document.body.replaceChildren(el("div", "locked-screen", err.message)));
})();
`;
