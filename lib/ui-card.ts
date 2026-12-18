// Reusable card, value-well (Peek / Copy / Inline Update), and unified pill components (/card.js).

export const UI_CARD_JS = `(() => {
  function el(tag, cls, text) {
    const node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined) node.textContent = text;
    return node;
  }

  const mkBtn = (cls, text, onClick) => {
    const b = el("button", cls, text);
    b.type = "button";
    b.addEventListener("click", onClick);
    return b;
  };

  function makeOriginPill(k, el, scopeChipMode, onJumpScope) {
    if (scopeChipMode) {
      const label = (k.definedAt || "") + (k.origin?.type === "override" ? " · override" : "");
      const pill = mkBtn("pill-tag pill-link" + (k.origin?.type === "override" ? " tone-blue" : ""), label, () => onJumpScope(k.definedAt));
      pill.title = "Open scope " + k.definedAt;
      return pill;
    }
    if (k.origin?.type === "override") return el("span", "pill-tag tone-blue", "override · " + k.origin.overridesScope);
    if (k.origin?.type === "inherited") {
      const pill = mkBtn("pill-tag pill-link", "from " + k.origin.fromScope, () => onJumpScope(k.origin.fromScope));
      pill.title = "Jump to parent scope " + k.origin.fromScope;
      return pill;
    }
    return el("span", "pill-tag", "local");
  }

  function makePolicyPill(k, el) {
    const tone = k.tier === "spend" ? "tone-err" : (k.caller !== "agent-ok" || k.tier === "root-crypto" ? "tone-warn" : "tone-ok");
    return el("span", "pill-tag " + tone, k.caller + " · " + k.tier);
  }

  function makeSyncPills(k, el) {
    const out = (k.sync || []).map((s) => el("span", "pill-tag " + (s.status === "synced" ? "tone-ok" : "tone-warn"), s.target + " · " + s.status));
    if (k.expiry_status === "expired" || k.expiry_status === "expiring_soon") {
      out.push(el("span", "pill-tag tone-err", k.expires_at ? k.expiry_status + " (" + k.expires_at + ")" : k.expiry_status));
    }
    return out;
  }

  function renderValueWell({ k, scopeName, state, el, api, reload, toast, rerender }) {
    const sourceScope = k.definedAt || scopeName;
    const revKey = sourceScope + ":" + state.env + ":" + k.name;
    const editId = scopeName + ":" + state.env + ":" + k.name;
    const well = el("div", "value-well" + (state.inlineEdit === editId ? " editing" : ""));

    if (state.inlineEdit === editId && state.role === "owner") {
      const row = el("div", "well-row");
      const inp = el("input", "well-input");
      inp.type = "password";
      inp.placeholder = "Paste or type new value...";
      inp.value = state.revealed[revKey] || "";

      const eye = mkBtn("btn-xs", "Show", () => {
        const plain = inp.type === "password";
        inp.type = plain ? "text" : "password";
        eye.textContent = plain ? "Hide" : "Show";
      });
      let targetScope = sourceScope;
      const saveBtn = mkBtn("btn-xs btn-primary", "Save", () => doSave());
      const cancelBtn = mkBtn("btn-xs", "Cancel", () => { state.inlineEdit = null; rerender(); });

      const doSave = async () => {
        if (!inp.value) { toast("Enter a secret value first", true); inp.focus(); return; }
        saveBtn.disabled = true;
        saveBtn.textContent = "Saving...";
        try {
          const isOverride = targetScope !== sourceScope;
          const payload = {
            role: state.role, scope: targetScope, env: state.env, key: k.name, value: inp.value,
            summary: isOverride ? "Child override created in vk ui" : "Updated value in vk ui",
          };
          if (isOverride) {
            Object.assign(payload, {
              desc: k.desc || "", caller: k.caller, tier: k.tier, egress: k.egress || [],
              shape: k.shape || "", owner: k.owner || "", issuer: k.issuer || "",
            });
          }
          await api("/api/set", { method: "POST", body: JSON.stringify(payload) });
          state.inlineEdit = null;
          if (state.revealed[revKey] !== undefined) state.revealed[targetScope + ":" + state.env + ":" + k.name] = inp.value;
          toast("Updated " + k.name + " in " + targetScope);
          await reload();
        } catch (err) {
          saveBtn.disabled = false;
          saveBtn.textContent = "Save";
          toast(err.message, true);
        }
      };

      inp.addEventListener("keydown", (e) => {
        if (e.key === "Enter") { e.preventDefault(); doSave(); }
        if (e.key === "Escape") { state.inlineEdit = null; rerender(); }
      });

      row.append(inp, eye, saveBtn, cancelBtn);
      well.appendChild(row);

      if (sourceScope !== scopeName) {
        const pick = el("div", "target-pick");
        pick.appendChild(el("span", "", "Write to:"));
        const srcBtn = el("button", "pill-tag tone-blue", "source (" + sourceScope + ")");
        const ovBtn = el("button", "pill-tag", "override (" + scopeName + ")");
        srcBtn.type = "button"; ovBtn.type = "button";
        srcBtn.addEventListener("click", () => {
          targetScope = sourceScope;
          srcBtn.className = "pill-tag tone-blue"; ovBtn.className = "pill-tag";
        });
        ovBtn.addEventListener("click", () => {
          targetScope = scopeName;
          ovBtn.className = "pill-tag tone-blue"; srcBtn.className = "pill-tag";
        });
        pick.append(srcBtn, ovBtn);
        well.appendChild(pick);
      }
      queueMicrotask(() => inp.focus());
      return well;
    }

    const row = el("div", "well-row");
    const disp = el("div", "well-display");
    const val = state.revealed[revKey];
    const togglePeek = async () => {
      if (state.role === "agent") return;
      if (state.revealed[revKey] !== undefined) { delete state.revealed[revKey]; rerender(); return; }
      try {
        const res = await api("/api/reveal", { method: "POST", body: JSON.stringify({ role: state.role, scope: sourceScope, env: state.env, key: k.name }) });
        state.revealed[revKey] = res.value;
        rerender();
      } catch (err) { toast(err.message, true); }
    };

    if (state.role === "agent") {
      disp.appendChild(el("span", "val-dots", "Protected (AI Agent)"));
    } else if (val !== undefined) {
      disp.appendChild(el("span", "val-secret", val));
    } else {
      const dots = el("span", "val-dots", "••••••••••••");
      dots.title = "Click to peek decrypted value";
      dots.addEventListener("click", togglePeek);
      disp.appendChild(dots);
    }
    if (k.fingerprint) disp.appendChild(el("span", "fp-chip", "fp:" + k.fingerprint.slice(0, 8)));
    row.appendChild(disp);

    if (state.role !== "agent") {
      const btns = el("div", "well-btns");
      btns.appendChild(mkBtn("btn-xs", val !== undefined ? "Hide" : "Peek", togglePeek));
      btns.appendChild(mkBtn("btn-xs", "Copy", async () => {
        try {
          let secret = state.revealed[revKey];
          if (secret === undefined) {
            const res = await api("/api/reveal", { method: "POST", body: JSON.stringify({ role: state.role, scope: sourceScope, env: state.env, key: k.name }) });
            secret = res.value;
          }
          await navigator.clipboard.writeText(secret);
          toast("Copied " + k.name);
        } catch (err) { toast(err.message, true); }
      }));
      if (state.role === "owner") btns.appendChild(mkBtn("btn-xs", "Update", () => { state.inlineEdit = editId; rerender(); }));
      row.appendChild(btns);
    }
    well.appendChild(row);
    return well;
  }

  function renderDrawerRows(k, el) {
    const rows = [
      ["Owner", k.owner],
      ["Egress", k.egress?.length ? k.egress.join(", ") : ""],
      ["Issuer", k.issuer],
      ["Last served", !k.gaps ? "" : k.last_served ? k.last_served.at.slice(0, 10) + " to " + (k.last_served.program || "?") + " (" + k.last_served.count30d + " in 30 days)" : "never on record"],
      ["Rotated", !k.gaps ? "" : k.last_rotated ? k.last_rotated.slice(0, 10) : "never"],
      ["Gaps", k.gaps && k.gaps.length ? k.gaps.join("; ") : ""],
      ["Shape", k.shape ? "/" + k.shape + "/" : ""],
      ["Origin", k.origin_source],
      ["Override", k.override_note],
      ["Note", k.note],
    ].filter(([, v]) => Boolean(v));
    if (!rows.length) return null;
    const box = el("div", "card-drawer");
    for (const [label, val] of rows) {
      box.append(el("div", "drawer-k", label), el("div", "drawer-v", val));
    }
    return box;
  }

  function renderKeyCard({ k, scopeName, compact, scopeChipMode, usedCount, state, el, api, reload, toast, rerender, onJumpScope, onOpenModal }) {
    const drawerId = (compact ? "k:" : "s:") + scopeName + ":" + k.name;
    const card = el("article", "key-card");

    const head = el("div", "card-head");
    const titleCol = el("div", "card-title-col");
    titleCol.appendChild(el("div", "key-name", k.name));
    head.appendChild(titleCol);
    head.appendChild(makeOriginPill(k, el, scopeChipMode, onJumpScope));
    card.appendChild(head);

    if (!compact && k.desc) {
      card.appendChild(el("div", "card-desc", k.desc));
    }

    card.appendChild(renderValueWell({ k, scopeName, state, el, api, reload, toast, rerender }));

    const foot = el("div", "card-foot");
    const pills = el("div", "pill-row");
    pills.appendChild(makePolicyPill(k, el));
    for (const sp of makeSyncPills(k, el)) pills.appendChild(sp);
    if (usedCount > 1) pills.appendChild(el("span", "pill-tag", "in " + usedCount + " scopes"));
    foot.appendChild(pills);

    const actions = el("div", "well-btns");
    const drawerNode = renderDrawerRows(k, el);
    if (drawerNode) {
      const open = state.openDrawers.has(drawerId);
      actions.appendChild(mkBtn("btn-xs", open ? "Less" : "Details", () => {
        if (state.openDrawers.has(drawerId)) state.openDrawers.delete(drawerId);
        else state.openDrawers.add(drawerId);
        rerender();
      }));
    }
    if (state.role === "owner") actions.appendChild(mkBtn("btn-xs", "Edit", () => onOpenModal(k.definedAt || scopeName, k)));
    foot.appendChild(actions);
    card.appendChild(foot);

    if (drawerNode && state.openDrawers.has(drawerId)) card.appendChild(drawerNode);
    return card;
  }

  window.VKCard = { makeOriginPill, makePolicyPill, makeSyncPills, renderValueWell, renderKeyCard };
})();
`;
