# Design Heritage: Where `@drm3/vault` Came From

> **Status: LIVE** - 2026-12-17. Why `@drm3/vault` exists, which cryptographic and operational ideas it derives from,
> and where it deliberately diverges from `.env`, file-encryption CLIs, and hosted secret managers.

## 1. The catalyst: AI coding agents broke the `.env` trust model

For twenty years, the developer workstation had a simple security boundary: **your laptop was yours**. Putting
`STRIPE_SECRET_KEY`, `CLOUDFLARE_API_KEY`, and `DATABASE_URL` in a `.env` file worked because the only thing reading
your workspace was you and your local compiler.

Autonomous coding agents (`Claude Code`, `Cursor`, `Codex`, `Antigravity`, and custom tool-calling loops) changed that
overnight. An agent working in your repository legitimately needs to run tests, call staging APIs, or deploy a worker —
but the moment plaintext `.env` files sit on disk, every billing key, registrar key, and signing seed in the folder is
one `cat` or `grep` away from entering a model's context window.

We needed a vault built for **two distinct callers sharing one machine**:

1. **The human owner**, verified by hardware biometrics (Touch ID, Windows Hello) or OS authentication (Linux PAM), who
   holds custody of `spend` and `root-crypto` credentials.
2. **The coding agent**, which should receive scoped, `agent-ok` operational keys injected directly into a child
   process's environment — and **never** see `human`, `spend`, or `root-crypto` secrets, even if it tampers with
   unencrypted metadata files.

## 2. Cryptographic & architectural lineage

`@drm3/vault` did not invent new cryptography. It stands on well-audited primitives and borrows the cleanest operational
ideas from four lineages:

| Lineage | What we derived from it | What we changed or added |
|---|---|---|
| **`age` (Filippo Valsorda)** | Modern, minimal public-key file encryption: X25519 key agreement, HKDF-SHA256 key derivation, per-file random data keys, and zero PGP web-of-trust complexity. | Bound every envelope's AES-256-GCM Additional Authenticated Data (AAD) to `(scope, env)` so an attacker cannot swap a `local` ciphertext into `prod`, and enforced `min_recipients >= 2` to prevent single-laptop lockout. |
| **Encrypted Git Configs** | Git-friendly encrypted files stored alongside code or in a dedicated store repo, with diffs you can review in pull requests. | Separated the public contract (`schema.json`, readable without decrypting) from the encrypted envelopes (`<scope>/<env>.vk.json`), while enforcing that **policy is always read from ciphertext**, never from `schema.json`. |
| **OS Keychains & Biometrics** | Keeping long-term private keys out of `~/.dotfiles` by delegating storage to macOS Keychain, Windows Credential Manager, and Linux Secret Service, and human presence to Touch ID, Windows Hello, and PAM. | Built zero-dependency native adapters directly on Node.js `>= 24` built-ins — no native C++ addons, no `node-gyp`, no Electron, and zero `dependencies` in `package.json`. |
| **Hierarchical Config Trees** | Top-down inheritance (`platform` → `platform/ingest` → `platform/ingest/feeds`) so shared tokens are defined once and overridden only where needed. | Hard root isolation: distinct top-level roots (e.g., `enterprise/partner-a`) **never** inherit from `platform`, preventing accidental cross-tenant secret bleed. |

## 3. Why zero dependencies and zero servers?

A secret manager sits at the very bottom of your trust stack. Every transitive npm dependency in a secret manager is a
supply-chain target with direct access to your credentials.

- **Zero npm dependencies:** `@drm3/vault` ships with empty `dependencies` and `devDependencies`. All cryptography
  (`X25519`, `HKDF-SHA256`, `AES-256-GCM`, `HMAC-SHA256`, `secp256k1`) uses Node's built-in `node:crypto` (OpenSSL),
  plus a 70-line dependency-free Keccak-256 (`lib/keccak.ts`) verified against published Ethereum test vectors.
- **Zero servers:** There is no SaaS control plane to go down, no monthly seat tax, no vendor lock-in, and no god-mode
  service account token sitting in CI. Your vault store is a plain Git repository of ciphertext envelopes.
- **Small, auditable files:** Every source file in `bin/`, `lib/`, `scripts/`, and `test/` is capped at **250 lines**
  by `npm run check:loc`, so any engineer can read the entire cryptographic and policy core in under twenty minutes.

## 4. How `@drm3/vault` compares

| Capability | Plain `.env` | `age` / Git-Encrypted Files | Hosted SaaS Vaults | `@drm3/vault` (`vk`) |
|---|---|---|---|---|
| Zero servers / works offline | Yes | Yes | No | **Yes** |
| Zero npm dependencies | N/A | Go binary | SDK + CLI | **Yes (Node >= 24)** |
| Encrypted at rest in Git | No | Yes | Remote DB | **Yes (X25519 + AES-256-GCM)** |
| Ciphertext-enforced AI-agent boundary | No | No | Partial (token-based) | **Yes (`caller` + `tier` in ciphertext)** |
| Native Touch ID / Windows Hello / PAM | No | No | Paid / SSO | **Yes (built-in)** |
| Hierarchical scopes + hard root isolation | No | No | Manual | **Yes** |
| Ephemeral localhost Inspector UI | No | No | Web console | **Yes (`vk ui`, strict CSP, 127.0.0.1)** |
| Cloudflare Workers push & secret harvest | No | No | Push only | **Yes (`push-cf` + `harvest-cf`)** |

## 5. Next reading

- [`overview.md`](overview.md) — every component and data flow as a diagram.
- [`envelope-and-scopes.md`](envelope-and-scopes.md) — exact wire format, AAD construction, and multi-device stanzas.
- [`threat-model.md`](threat-model.md) — every threat, its control, its test, and the honest limits of the design.
