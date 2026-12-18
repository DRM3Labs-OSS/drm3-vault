// Keys-Only View (Compact Cards + Dense Rows table) for DRM3 Vault Inspector (/keys-view.js).

export const UI_KEYS_VIEW_JS = `(() => {
  function collectUniqueKeys(state) {
    const byOrigin = new Map();
    for (const node of state.nodes) {
      for (const k of node.keys || []) {
        const defScope = k.definedAt || node.scope;
        const uid = defScope + "::" + k.name;
        if (!byOrigin.has(uid)) {
          byOrigin.set(uid, { key: k, defScope, nodeScope: node.scope });
        }
      }
    }
    return [...byOrigin.values()].sort((a, b) => a.key.name.localeCompare(b.key.name) || a.defScope.localeCompare(b.defScope));
  }

  function matchesFilter(entry, state) {
    const k = entry.key;
    const f = state.keyFilter;
    if (f === "agent-ok" && k.caller !== "agent-ok") return false;
    if (f === "human" && !(k.caller !== "agent-ok" || k.tier === "spend" || k.tier === "root-crypto")) return false;
    if (f === "synced" && !(k.sync || []).some((s) => s.status === "synced")) return false;
    if (f === "drifted" && !(k.sync || []).some((s) => s.status !== "synced")) return false;
    if (f === "overrides" && k.origin?.type !== "override") return false;

    const q = state.search.trim().toLowerCase();
    if (!q) return true;
    return (
      k.name.toLowerCase().includes(q) ||
      entry.defScope.toLowerCase().includes(q) ||
      (k.owner || "").toLowerCase().includes(q) ||
      (k.sync || []).some((s) => s.target.toLowerCase().includes(q))
    );
  }

  function renderRows(entries, state, el, api, reload, toast, rerender, onJumpScope, onOpenModal) {
    const wrap = el("div", "keys-table-wrap");
    const table = el("table", "keys-table");
    const thead = el("thead");
    const hr = el("tr");
    for (const h of ["Key", "Scope", "Policy & Sync", "Value (Peek / Copy / Update)", ""]) {
      hr.appendChild(el("th", "", h));
    }
    thead.appendChild(hr);
    table.appendChild(thead);

    const tbody = el("tbody");
    for (const entry of entries) {
      const k = entry.key;
      const tr = el("tr");
      const tdName = el("td");
      tdName.appendChild(el("span", "key-name", k.name));

      const tdScope = el("td");
      tdScope.appendChild(window.VKCard.makeOriginPill(k, el, true, onJumpScope));

      const tdPolicy = el("td");
      const pills = el("div", "pill-row");
      pills.appendChild(window.VKCard.makePolicyPill(k, el));
      for (const sp of window.VKCard.makeSyncPills(k, el)) pills.appendChild(sp);
      tdPolicy.appendChild(pills);

      const tdWell = el("td", "cell-well");
      tdWell.appendChild(window.VKCard.renderValueWell({
        k, scopeName: entry.defScope, state, el, api, reload, toast, rerender,
      }));

      const tdAct = el("td");
      if (state.role === "owner") {
        const editBtn = el("button", "btn-xs", "Edit");
        editBtn.type = "button";
        editBtn.addEventListener("click", () => onOpenModal(entry.defScope, k));
        tdAct.appendChild(editBtn);
      }

      tr.append(tdName, tdScope, tdPolicy, tdWell, tdAct);
      tbody.appendChild(tr);
    }
    table.appendChild(tbody);
    wrap.appendChild(table);
    return wrap;
  }

  function renderKeysView({ state, el, api, reload, toast, rerender, onJumpScope, onOpenModal }) {
    const head = document.getElementById("view-head");
    const banner = document.getElementById("scope-banner");
    const root = document.getElementById("cards-root");
    head.innerHTML = "";
    banner.innerHTML = "";
    banner.classList.add("hidden");
    root.innerHTML = "";

    const all = collectUniqueKeys(state);
    const filtered = all.filter((e) => matchesFilter(e, state));

    head.appendChild(el("div", "view-title", "Keys Only · " + state.env));
    const meta = el("div", "view-meta");
    meta.appendChild(el("span", "pill-tag", filtered.length + " of " + all.length + " unique keys"));
    const withheldCount = state.nodes.reduce((n, s) => n + (s.withheld?.length || 0), 0);
    if (withheldCount > 0) meta.appendChild(el("span", "pill-tag tone-warn", withheldCount + " role-withheld"));
    head.appendChild(meta);

    if (!filtered.length) {
      root.appendChild(el("div", "empty-box", "No keys match the active filter and search query."));
      return;
    }

    if (state.keysLayout === "rows") {
      root.appendChild(renderRows(filtered, state, el, api, reload, toast, rerender, onJumpScope, onOpenModal));
      return;
    }

    const grid = el("div", "card-grid compact");
    for (const entry of filtered) {
      const usedCount = (state.whereUsed[entry.key.name] || []).length;
      grid.appendChild(window.VKCard.renderKeyCard({
        k: entry.key,
        scopeName: entry.defScope,
        compact: true,
        scopeChipMode: true,
        usedCount,
        state,
        el,
        api,
        reload,
        toast,
        rerender,
        onJumpScope,
        onOpenModal,
      }));
    }
    root.appendChild(grid);
  }

  window.VKKeysView = { renderKeysView, collectUniqueKeys };
})();
`;
