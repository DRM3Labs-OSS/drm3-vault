# docs/: the `@drm3/vault` documentation

> **Status: LIVE** - 2026-12-17. The index. Start with the overview or design heritage; each page links to the rest.

| Document | What it covers |
|---|---|
| [`architecture/overview.md`](architecture/overview.md) | **Start here.** How the vault works on one page: the parts, the store, the envelope, scopes, who is given a key, every flow as a diagram, and where the trust ends. |
| [`architecture/design-heritage.md`](architecture/design-heritage.md) | **Why we built it.** Where `@drm3/vault` came from (`age`, git-encrypted configs, OS keychains, AI-agent threat boundaries) and how it compares to `.env` and hosted secret managers. |
| [`architecture/envelope-and-scopes.md`](architecture/envelope-and-scopes.md) | The byte-level detail: the envelope format and its AAD, harvest and wallet bundles, multi-device stanzas, scope resolution, and which fields are public vs. sealed. |
| [`architecture/threat-model.md`](architecture/threat-model.md) | Each threat, the control that answers it, and the test that holds the control; the honest limits of the design. |
| [`product/platforms-and-setup.md`](product/platforms-and-setup.md) | Setup guide for **macOS**, **Windows 10/11**, **Ubuntu / Linux**, headless CI, and cross-OS multi-device onboarding (`vk device`). |
| [`product/gradual-migration.md`](product/gradual-migration.md) | A step-by-step guide to retiring flat `.env` files one key or one service at a time without breaking running code. |

The diagrams are SVG files in [`architecture/img/`](architecture/img/), UI screenshots live in
[`product/img/`](product/img/), and Mermaid blocks live inside the pages; GitHub renders all three.
`npm run check:docs` verifies that every page carries a `Status:` line and that every relative link and image resolves.
