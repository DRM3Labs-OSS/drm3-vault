// Static HTML shell for the localhost DRM3 Vault Inspector (strict CSP: zero inline scripts or styles).

export const UI_HTML = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>DRM3 Vault</title>
  <link rel="stylesheet" href="/style.css" />
</head>
<body>
  <header class="topbar">
    <div class="topbar-row">
      <div class="brand">
        <span class="brand-mark" aria-hidden="true">
          <svg viewBox="0 0 64 64" fill="none">
            <text x="32" y="38" text-anchor="middle" font-family="-apple-system,BlinkMacSystemFont,sans-serif" font-weight="800" font-size="34" fill="#f4f1e8">3</text>
            <circle cx="17" cy="52" r="4.8" fill="#fbbf24"></circle>
            <circle cx="32" cy="52" r="4.8" fill="#fbbf24"></circle>
            <circle cx="47" cy="52" r="4.8" fill="#fbbf24"></circle>
          </svg>
        </span>
        <span class="brand-title">DRM3 Vault</span>
        <span class="stat-pill"><span class="local-dot" aria-hidden="true"></span><span id="hdr-stats">0 scopes · 0 keys</span></span>
        <span id="synthetic-badge" class="pill-tag tone-warn hidden">DEMO STORE</span>
      </div>

      <div class="seg-group" id="view-group" role="tablist" aria-label="Workspace View">
        <button data-view="scopes" class="seg-btn active">Scope Cards</button>
        <button data-view="keys" class="seg-btn">Keys Only</button>
        <button data-view="usage" class="seg-btn">Sync &amp; Usage</button>
      </div>

      <div class="controls">
        <div class="seg-group" id="env-group" aria-label="Environment">
          <button data-env="prod" class="seg-btn active">prod</button>
          <button data-env="local" class="seg-btn">local</button>
        </div>
        <div class="seg-group" id="role-group" aria-label="Simulate Role">
          <button data-role="owner" class="seg-btn active">Owner</button>
          <button data-role="agent" class="seg-btn">AI Agent</button>
          <button data-role="contractor" id="contractor-pill" class="seg-btn hidden">Contractor</button>
        </div>
        <button id="close-btn" class="btn btn-danger">Lock &amp; Exit</button>
      </div>
    </div>

    <div class="subbar">
      <input id="search-input" class="search" type="search" placeholder="Search keys, scopes, workers... ( / )" />
      <div id="sub-filters" class="sub-filters"></div>
    </div>
  </header>

  <main id="workspace" class="workspace">
    <aside id="tree-panel" class="panel tree-panel">
      <div class="panel-head">
        <span class="panel-title">Scopes</span>
        <button id="toggle-all-btn" class="btn btn-ghost">Collapse</button>
      </div>
      <div id="tree-list" class="tree-list"></div>
    </aside>

    <section id="content-panel" class="content-panel">
      <div id="view-head" class="view-head"></div>
      <div id="scope-banner" class="scope-banner hidden"></div>
      <div id="cards-root" class="cards-root"></div>
    </section>
  </main>

  <div id="modal-backdrop" class="modal-backdrop hidden">
    <div class="modal-card" role="dialog" aria-modal="true">
      <form id="edit-form" class="edit-form"></form>
    </div>
  </div>

  <div id="toast-root" class="toast-root" aria-live="polite"></div>

  <script src="/card.js"></script>
  <script src="/keys-view.js"></script>
  <script src="/editor.js"></script>
  <script src="/app.js"></script>
</body>
</html>
`;
