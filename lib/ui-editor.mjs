// Modal Key Editor + Sync & Usage KPI view for DRM3 Vault Inspector (/editor.js).

export const UI_EDITOR_JS = `(() => {
  function labeledField(el, labelText, inputEl) {
    const wrap = el("label", "field-lbl", labelText);
    wrap.appendChild(inputEl);
    return wrap;
  }

  function closeModal() {
    document.getElementById("modal-backdrop").classList.add("hidden");
    document.getElementById("edit-form").innerHTML = "";
  }

  function openModal(state, defaultScope, keyObj, el, api, reload, toast) {
    const backdrop = document.getElementById("modal-backdrop");
    const form = document.getElementById("edit-form");
    form.innerHTML = "";
    backdrop.classList.remove("hidden");
    const isNew = !keyObj;

    const head = el("div", "card-head");
    head.appendChild(el("div", "view-title", (isNew ? "Add Key" : "Edit " + keyObj.name) + " · " + state.env));
    const xBtn = el("button", "btn btn-ghost", "Close");
    xBtn.type = "button";
    xBtn.addEventListener("click", closeModal);
    head.appendChild(xBtn);
    form.appendChild(head);

    const grid = el("div", "form-grid");
    const scopeSel = el("select");
    for (const n of state.nodes.filter((s) => !s.targetLocked)) {
      const o = el("option", "", n.scope);
      o.value = n.scope;
      if (n.scope === defaultScope) o.selected = true;
      scopeSel.appendChild(o);
    }
    scopeSel.disabled = !isNew;

    const nameIn = el("input");
    nameIn.placeholder = "STRIPE_LIVE_KEY";
    nameIn.value = keyObj?.name || "";
    nameIn.readOnly = !isNew;

    const valWrap = el("div", "input-row");
    const valIn = el("input");
    valIn.type = "password";
    valIn.placeholder = isNew ? "Required secret value" : "Blank keeps current value";
    const valEye = el("button", "btn btn-ghost", "Show");
    valEye.type = "button";
    valEye.addEventListener("click", () => {
      const show = valIn.type === "password";
      valIn.type = show ? "text" : "password";
      valEye.textContent = show ? "Hide" : "Show";
    });
    valWrap.append(valIn, valEye);

    const callerSel = el("select");
    for (const c of ["agent-ok", "human", "ci"]) {
      const o = el("option", "", c); o.value = c;
      if ((keyObj?.caller || "human") === c) o.selected = true;
      callerSel.appendChild(o);
    }
    const tierSel = el("select");
    for (const t of ["read", "write", "deploy", "spend", "root-crypto"]) {
      const o = el("option", "", t); o.value = t;
      if ((keyObj?.tier || "read") === t) o.selected = true;
      tierSel.appendChild(o);
    }

    const egressIn = el("input"); egressIn.placeholder = "api.example.com"; egressIn.value = (keyObj?.egress || []).join(", ");
    const shapeIn = el("input"); shapeIn.placeholder = "^sk_live_[a-z0-9]+$"; shapeIn.value = keyObj?.shape || "";
    const ownerIn = el("input"); ownerIn.placeholder = "Team or owner"; ownerIn.value = keyObj?.owner || "";
    const origIn = el("input"); origIn.placeholder = "Migrated from .env"; origIn.value = keyObj?.origin_source || "";
    const issuerIn = el("input"); issuerIn.placeholder = "Dashboard / vendor portal"; issuerIn.value = keyObj?.issuer || "";
    const expIn = el("input"); expIn.placeholder = "2027-01-15"; expIn.value = keyObj?.expires_at || "";

    grid.append(
      labeledField(el, "Scope", scopeSel),
      labeledField(el, "Key Name", nameIn),
      labeledField(el, "Secret Value", valWrap),
      labeledField(el, "Caller Policy", callerSel),
      labeledField(el, "Risk Tier", tierSel),
      labeledField(el, "Allowed Egress Hosts", egressIn),
      labeledField(el, "Shape Regex", shapeIn),
      labeledField(el, "Owner", ownerIn),
      labeledField(el, "Origin / Provenance", origIn),
      labeledField(el, "Issuer Breadcrumb", issuerIn),
      labeledField(el, "Expires At (ISO)", expIn),
    );
    form.appendChild(grid);

    const descIn = el("input"); descIn.placeholder = "Short public contract: what code expects"; descIn.value = keyObj?.desc || "";
    const noteIn = el("textarea"); noteIn.rows = 2; noteIn.placeholder = "Encrypted operator runbook note"; noteIn.value = keyObj?.note || "";
    const ovNoteIn = el("input"); ovNoteIn.placeholder = "Why this child scope overrides its parent"; ovNoteIn.value = keyObj?.override_note || "";
    const errBox = el("div", "pill-tag tone-err hidden");

    form.append(
      labeledField(el, "Public Description (desc)", descIn),
      labeledField(el, "Encrypted Custody Note (note)", noteIn),
      labeledField(el, "Override Note", ovNoteIn),
      errBox,
    );

    const actions = el("div", "well-btns");
    const saveBtn = el("button", "btn btn-primary", "Encrypt & Save"); saveBtn.type = "submit";
    const cancelBtn = el("button", "btn", "Cancel"); cancelBtn.type = "button";
    cancelBtn.addEventListener("click", closeModal);
    actions.append(saveBtn, cancelBtn);
    form.appendChild(actions);

    form.onsubmit = async (e) => {
      e.preventDefault();
      saveBtn.disabled = true;
      try {
        const keyName = nameIn.value.trim();
        await api("/api/set", {
          method: "POST",
          body: JSON.stringify({
            role: state.role, scope: scopeSel.value, env: state.env, key: keyName,
            value: valIn.value || undefined, desc: descIn.value, note: noteIn.value,
            override_note: ovNoteIn.value, caller: callerSel.value, tier: tierSel.value,
            egress: egressIn.value, shape: shapeIn.value, owner: ownerIn.value,
            origin_source: origIn.value, issuer: issuerIn.value, expires_at: expIn.value || null,
          }),
        });
        closeModal();
        toast("Saved " + keyName);
        await reload();
      } catch (err) {
        saveBtn.disabled = false;
        errBox.textContent = err.message;
        errBox.classList.remove("hidden");
      }
    };
  }

  function addKpi(grid, el, val, lbl) {
    const c = el("div", "kpi-card");
    c.append(el("div", "kpi-val", String(val)), el("div", "kpi-lbl", lbl));
    grid.appendChild(c);
  }

  function renderUsageView(state, el, onJumpScope) {
    const head = document.getElementById("view-head");
    const banner = document.getElementById("scope-banner");
    const root = document.getElementById("cards-root");
    head.innerHTML = "";
    banner.innerHTML = "";
    banner.classList.add("hidden");
    root.innerHTML = "";

    head.appendChild(el("div", "view-title", "Sync & Usage · " + state.env));
    const unique = window.VKKeysView.collectUniqueKeys(state);
    let synced = 0; let drifted = 0; let agentOk = 0; let gated = 0;
    for (const u of unique) {
      if (u.key.caller === "agent-ok" && u.key.tier !== "spend" && u.key.tier !== "root-crypto") agentOk++;
      else gated++;
      for (const s of u.key.sync || []) {
        if (s.status === "synced") synced++; else drifted++;
      }
    }

    const kpis = el("div", "kpi-grid");
    addKpi(kpis, el, state.nodes.length, "Scopes");
    addKpi(kpis, el, unique.length, "Unique Keys");
    addKpi(kpis, el, agentOk, "Agent-OK");
    addKpi(kpis, el, gated, "Human / Gated");
    addKpi(kpis, el, synced, "CF Synced");
    addKpi(kpis, el, drifted, "CF Drifted");
    root.appendChild(kpis);

    const q = state.search.trim().toLowerCase();
    const names = Object.keys(state.whereUsed).sort().filter((n) => !q || n.toLowerCase().includes(q));
    if (!names.length) {
      root.appendChild(el("div", "empty-box", "No readable keys match."));
      return;
    }

    const grid = el("div", "card-grid compact");
    const byKeySync = new Map();
    for (const u of unique) {
      if ((u.key.sync || []).length) byKeySync.set(u.key.name, [...(byKeySync.get(u.key.name) || []), ...u.key.sync]);
    }
    for (const name of names) {
      const card = el("article", "key-card");
      const h = el("div", "card-head");
      h.appendChild(el("div", "key-name", name));
      h.appendChild(el("span", "pill-tag", state.whereUsed[name].length + " scopes"));
      card.appendChild(h);

      const pills = el("div", "pill-row");
      for (const occ of state.whereUsed[name]) {
        const b = el("button", "pill-tag pill-link" + (occ.relation === "override" ? " tone-blue" : ""), occ.scope + " · " + occ.relation);
        b.type = "button";
        b.addEventListener("click", () => onJumpScope(occ.scope));
        pills.appendChild(b);
      }
      for (const s of byKeySync.get(name) || []) {
        pills.appendChild(el("span", "pill-tag " + (s.status === "synced" ? "tone-ok" : "tone-warn"), s.target + " · " + s.status));
      }
      card.appendChild(pills);
      grid.appendChild(card);
    }
    root.appendChild(grid);
  }

  window.VKUiEditor = { openModal, closeModal, renderUsageView };
})();
`;
