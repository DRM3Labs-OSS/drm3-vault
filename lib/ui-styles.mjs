// Architectural light-gray, silver & gold stylesheet for DRM3 Vault Inspector (/style.css, strict CSP).

export const UI_CSS = `:root {
  color-scheme: light;
  --bg: #ecebe7;
  --surface: #ffffff;
  --surface-2: #f5f4f0;
  --surface-hi: #eae8e2;
  --well: #f2f1ec;
  --border: #dcd9d0;
  --border-hi: #bfb9ab;
  --fg: #17130c;
  --fg-2: #4a453c;
  --muted: #7b7568;
  --gold: #b47b09;
  --gold-bright: #fbbf24;
  --gold-soft: #fef6df;
  --gold-line: #ebd089;
  --ok: #047840;
  --ok-dot: #05a154;
  --ok-soft: #e7f6ee;
  --ok-line: #a7dfc1;
  --err: #b4233b;
  --err-soft: #fdecef;
  --err-line: #f3b8c2;
  --blue: #1d4ed8;
  --blue-soft: #eaf1ff;
  --blue-line: #bfd3fe;
  --mono: ui-monospace, "SF Mono", SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  --shadow-sm: 0 1px 2px rgba(23, 19, 12, 0.05);
  --shadow-card: 0 1px 3px rgba(23, 19, 12, 0.06), 0 8px 24px rgba(23, 19, 12, 0.04);
}
* { box-sizing: border-box; }
html { background: var(--bg); }
body {
  margin: 0; min-height: 100vh; color: var(--fg); font-size: 13px; line-height: 1.5;
  font-family: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", sans-serif;
  background: var(--bg); -webkit-font-smoothing: antialiased;
}
.hidden { display: none !important; }
button, input, select, textarea { font-family: inherit; }

/* Topbar & Subbar */
.topbar {
  position: sticky; top: 0; z-index: 20; padding: 13px 28px; display: grid; gap: 11px;
  background: rgba(250, 249, 246, 0.92); backdrop-filter: blur(14px);
  border-bottom: 1px solid var(--border); box-shadow: 0 2px 12px rgba(23, 19, 12, 0.04);
}
.topbar-row { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 14px; }
.brand { display: flex; align-items: center; gap: 11px; }
.brand-mark {
  width: 30px; height: 30px; display: grid; place-items: center;
  background: #17130c; color: #f4f1e8; flex-shrink: 0;
}
.brand-mark svg { width: 22px; height: 22px; display: block; }
.brand-title { font-weight: 700; font-size: 15.5px; letter-spacing: -0.02em; color: var(--fg); }
.local-dot { width: 7px; height: 7px; border-radius: 999px; background: var(--ok-dot); }
.stat-pill {
  display: inline-flex; align-items: center; gap: 6px; font-family: var(--mono); font-size: 11px;
  color: var(--fg-2); background: var(--surface-2); border: 1px solid var(--border); padding: 3px 10px; border-radius: 999px;
}
.controls { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
.seg-group {
  display: inline-flex; align-items: center; background: var(--surface-hi); border: 1px solid var(--border);
  border-radius: 8px; padding: 3px; gap: 2px;
}
.seg-btn {
  background: transparent; color: var(--muted); border: none; border-radius: 6px;
  padding: 5px 12px; font-size: 12px; font-weight: 500; cursor: pointer; transition: all 0.14s ease;
}
.seg-btn:hover { color: var(--fg); }
.seg-btn.active {
  background: var(--surface); color: var(--fg); font-weight: 600;
  box-shadow: 0 1px 3px rgba(23, 19, 12, 0.12), 0 0 0 1px rgba(23, 19, 12, 0.05);
}
.subbar { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 10px; }
.search {
  background: var(--surface); color: var(--fg); border: 1px solid var(--border); border-radius: 8px;
  padding: 7px 13px; font-size: 12.5px; min-width: 280px; flex: 0 1 390px; box-shadow: var(--shadow-sm);
  transition: border-color 0.15s, box-shadow 0.15s;
}
.search::placeholder { color: var(--muted); }
.search:focus { outline: none; border-color: var(--fg); box-shadow: 0 0 0 3px rgba(23, 19, 12, 0.08); }
.sub-filters { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; flex: 1; justify-content: flex-end; }

/* Buttons & Pills */
.btn {
  background: var(--surface); color: var(--fg-2); border: 1px solid var(--border); border-radius: 7px;
  padding: 6px 12px; font-size: 12px; font-weight: 500; cursor: pointer; white-space: nowrap;
  box-shadow: var(--shadow-sm); transition: all 0.13s ease;
}
.btn:hover { color: var(--fg); border-color: var(--border-hi); background: var(--surface-2); }
.btn-primary {
  background: #17130c; border-color: #17130c; color: #f4f1e8; font-weight: 600;
}
.btn-primary:hover { background: #2c261b; border-color: #2c261b; color: #fff; }
.btn-ghost { background: transparent; border-color: transparent; color: var(--muted); padding: 3px 8px; font-size: 11px; box-shadow: none; }
.btn-ghost:hover { color: var(--fg); background: var(--surface-hi); }
.btn-xs {
  background: var(--surface); color: var(--fg-2); border: 1px solid var(--border); border-radius: 6px;
  padding: 3.5px 9px; font-size: 11px; font-weight: 500; cursor: pointer; white-space: nowrap;
  box-shadow: var(--shadow-sm); transition: all 0.12s ease;
}
.btn-xs:hover { color: var(--fg); border-color: var(--fg); }
.btn-danger { color: var(--err); border-color: var(--err-line); background: var(--err-soft); }
.btn-danger:hover { color: #fff; border-color: var(--err); background: var(--err); }
.pill-tag {
  display: inline-flex; align-items: center; gap: 4px; font-family: var(--mono); font-size: 10.5px; font-weight: 600;
  padding: 2.5px 8px; border-radius: 999px; border: 1px solid var(--border); background: var(--surface-2);
  color: var(--fg-2); white-space: nowrap;
}
.pill-link { cursor: pointer; transition: border-color 0.12s, color 0.12s; }
.pill-link:hover { border-color: var(--fg); color: var(--fg); }
.tone-ok { color: var(--ok); border-color: var(--ok-line); background: var(--ok-soft); }
.tone-warn { color: var(--gold); border-color: var(--gold-line); background: var(--gold-soft); }
.tone-err { color: var(--err); border-color: var(--err-line); background: var(--err-soft); }
.tone-blue { color: var(--blue); border-color: var(--blue-line); background: var(--blue-soft); }

/* Workspace & Tree */
.workspace { display: grid; grid-template-columns: 268px minmax(0, 1fr); gap: 22px; padding: 22px 28px 40px; max-width: 1580px; margin: 0 auto; align-items: start; }
.workspace.full-width { grid-template-columns: minmax(0, 1fr); }
@media (max-width: 900px) { .workspace { grid-template-columns: 1fr; } }
.panel { background: var(--surface-2); border: 1px solid var(--border); border-radius: 12px; padding: 14px; box-shadow: var(--shadow-card); }
.tree-panel { position: sticky; top: 116px; max-height: calc(100vh - 136px); overflow: auto; }
.panel-head { display: flex; align-items: center; justify-content: space-between; padding-bottom: 10px; margin-bottom: 8px; border-bottom: 1px solid var(--border); }
.panel-title { font-size: 10.5px; text-transform: uppercase; letter-spacing: 0.09em; color: var(--muted); font-weight: 700; }
.tree-row {
  display: flex; align-items: center; justify-content: space-between; padding: 6px 9px; border-radius: 7px;
  cursor: pointer; gap: 6px; margin-bottom: 2px; border: 1px solid transparent; transition: all 0.12s ease;
}
.tree-row:hover { background: var(--surface-hi); }
.tree-row.selected { background: var(--surface); border-color: var(--border); color: var(--fg); font-weight: 600; box-shadow: var(--shadow-sm); }
.tree-row.depth-0 { padding-left: 9px; }
.tree-row.depth-1 { padding-left: 21px; }
.tree-row.depth-2 { padding-left: 33px; }
.tree-row.depth-3 { padding-left: 45px; }
.tree-row.depth-4 { padding-left: 57px; }
.tree-row.depth-5 { padding-left: 69px; }
.tree-left { display: flex; align-items: center; gap: 6px; min-width: 0; }
.tree-caret { background: none; border: none; color: var(--muted); cursor: pointer; width: 14px; padding: 0; font-size: 10px; flex-shrink: 0; }
.tree-name { font-family: var(--mono); font-size: 12px; color: var(--fg-2); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.tree-row.selected .tree-name { color: var(--fg); }
.tree-name.locked { text-decoration: line-through; color: var(--muted); opacity: 0.7; }
.tree-count { font-family: var(--mono); font-size: 10.5px; color: var(--muted); background: var(--bg); padding: 1px 7px; border-radius: 999px; }

/* Content Head & Banner */
.content-panel { display: grid; gap: 16px; min-width: 0; }
.view-head { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 10px; }
.view-title { font-family: var(--mono); font-size: 18px; font-weight: 700; letter-spacing: -0.02em; color: var(--fg); }
.view-meta { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; }
.scope-banner {
  background: var(--surface); border: 1px solid var(--border); border-left: 3px solid var(--gold-bright);
  border-radius: 10px; padding: 12px 16px; display: flex; flex-wrap: wrap; align-items: center;
  justify-content: space-between; gap: 8px; color: var(--fg-2); font-size: 12.5px; box-shadow: var(--shadow-sm);
}
.banner-note { width: 100%; padding-top: 8px; margin-top: 2px; border-top: 1px solid var(--border); color: var(--fg); }

/* Card Grids & Key Cards */
.card-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(380px, 1fr)); gap: 16px; }
.card-grid.compact { grid-template-columns: repeat(auto-fill, minmax(380px, 1fr)); gap: 14px; }
.key-card {
  background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 16px 18px;
  display: flex; flex-direction: column; justify-content: space-between; gap: 12px;
  box-shadow: var(--shadow-card); transition: border-color 0.15s ease, transform 0.15s ease;
}
.key-card:hover { border-color: var(--border-hi); transform: translateY(-1px); }
.card-head { display: flex; flex-wrap: wrap; align-items: flex-start; justify-content: space-between; gap: 6px 10px; }
.card-title-col { display: flex; flex-direction: column; gap: 4px; min-width: 0; }
.key-name { font-family: var(--mono); font-weight: 700; font-size: 13.5px; color: var(--fg); word-break: break-all; letter-spacing: -0.01em; }
.card-desc { font-size: 12.5px; color: var(--fg-2); display: -webkit-box; -webkit-line-clamp: 2; -webkit-box-orient: vertical; overflow: hidden; }

/* Interactive Value Well */
.value-well { background: var(--well); border: 1px solid var(--border); border-radius: 8px; padding: 8px 11px; display: grid; gap: 7px; }
.value-well.editing { border-color: var(--fg); background: var(--surface); }
.well-row { display: flex; align-items: center; justify-content: space-between; gap: 8px; min-width: 0; }
.well-display { display: flex; align-items: center; gap: 8px; min-width: 0; flex: 1; overflow: hidden; }
.val-dots { font-family: var(--mono); color: var(--muted); letter-spacing: 0.12em; font-size: 12px; cursor: pointer; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.val-dots:hover { color: var(--fg); }
.val-secret { font-family: var(--mono); font-size: 12px; color: var(--fg); font-weight: 600; word-break: break-all; user-select: all; }
.fp-chip { font-family: var(--mono); font-size: 10px; color: var(--muted); background: var(--surface); border: 1px solid var(--border); border-radius: 5px; padding: 1.5px 6px; flex-shrink: 0; }
.well-btns { display: flex; align-items: center; gap: 4px; flex-shrink: 0; }
.well-input { flex: 1; min-width: 0; background: var(--surface); color: var(--fg); border: 1px solid var(--border-hi); border-radius: 6px; padding: 5px 9px; font-family: var(--mono); font-size: 12px; }
.well-input:focus { outline: none; border-color: var(--fg); }
.target-pick { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; font-size: 11px; color: var(--fg-2); }

/* Card Footer & Expandable Details Drawer */
.card-foot { display: flex; align-items: center; justify-content: space-between; gap: 8px; padding-top: 10px; border-top: 1px solid var(--border); }
.pill-row { display: flex; flex-wrap: wrap; align-items: center; gap: 5px; }
.card-drawer { background: var(--well); border: 1px solid var(--border); border-radius: 8px; padding: 10px 12px; display: grid; grid-template-columns: 82px minmax(0, 1fr); gap: 5px 10px; font-size: 12px; }
.drawer-k { font-size: 10px; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); font-weight: 700; padding-top: 2px; }
.drawer-v { color: var(--fg-2); word-break: break-word; }

/* Keys-Only Rows Table */
.keys-table-wrap { background: var(--surface); border: 1px solid var(--border); border-radius: 12px; overflow-x: auto; box-shadow: var(--shadow-card); }
.keys-table { width: 100%; border-collapse: collapse; font-size: 12.5px; }
.keys-table th { text-align: left; font-size: 10.5px; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); padding: 11px 15px; border-bottom: 1px solid var(--border); background: var(--surface-2); }
.keys-table td { padding: 10px 15px; border-bottom: 1px solid var(--border); vertical-align: middle; }
.keys-table tr:last-child td { border-bottom: none; }
.keys-table tr:hover td { background: var(--surface-2); }
.cell-well { min-width: 280px; }

/* Usage & Modal & Toast */
.kpi-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 12px; }
.kpi-card { background: var(--surface); border: 1px solid var(--border); border-radius: 11px; padding: 14px 16px; box-shadow: var(--shadow-card); }
.kpi-val { font-family: var(--mono); font-size: 23px; font-weight: 700; color: var(--fg); font-variant-numeric: tabular-nums; }
.kpi-lbl { font-size: 10.5px; text-transform: uppercase; letter-spacing: 0.07em; color: var(--muted); margin-top: 2px; }
.empty-box { background: var(--surface); border: 1px dashed var(--border-hi); border-radius: 12px; padding: 28px; text-align: center; color: var(--fg-2); }
.withheld-box { background: var(--gold-soft); border: 1px solid var(--gold-line); border-radius: 10px; padding: 12px 15px; color: #7c5206; font-size: 12.5px; font-weight: 500; }
.modal-backdrop { position: fixed; inset: 0; z-index: 50; background: rgba(23, 19, 12, 0.45); backdrop-filter: blur(4px); display: flex; align-items: center; justify-content: center; padding: 20px; }
.modal-card { width: 100%; max-width: 720px; max-height: 90vh; overflow: auto; background: var(--surface); border: 1px solid var(--border); border-radius: 14px; padding: 22px; box-shadow: 0 24px 64px rgba(23, 19, 12, 0.25); }
.edit-form { display: grid; gap: 13px; }
.form-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 11px; }
.field-lbl { display: grid; gap: 5px; font-size: 10.5px; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); font-weight: 700; }
.field-lbl input, .field-lbl select, .field-lbl textarea { width: 100%; background: var(--surface-2); color: var(--fg); border: 1px solid var(--border); border-radius: 7px; padding: 8px 10px; font-size: 12.5px; text-transform: none; letter-spacing: normal; font-weight: 400; }
.field-lbl input:focus, .field-lbl select:focus, .field-lbl textarea:focus { outline: none; border-color: var(--fg); background: var(--surface); }
.input-row { display: flex; gap: 6px; }
.toast-root { position: fixed; bottom: 20px; right: 20px; z-index: 60; display: grid; gap: 8px; }
.toast { background: #17130c; border: 1px solid #33302a; color: #f4f1e8; border-radius: 9px; padding: 10px 15px; font-size: 12.5px; box-shadow: 0 10px 28px rgba(23, 19, 12, 0.25); }
.toast.err { background: var(--err); border-color: var(--err); color: #fff; }
.locked-screen { padding: 64px 24px; text-align: center; font-size: 15px; color: var(--fg-2); }
`;
