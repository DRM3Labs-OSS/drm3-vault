![DRM3 Vault — Zero-server, zero-dependency encrypted secret vault](docs/product/img/drm3-vault-banner-light.png)

# `@drm3/vault` (`vk`)

**Stop letting AI coding agents read your `.env` files.**

A zero-server, zero-dependency hierarchical secret vault built for multi-service repositories and AI-agent coding workflows on **macOS**, **Windows**, and **Linux**.

[![CI](https://github.com/DRM3Labs-OSS/drm3-vault/actions/workflows/ci.yml/badge.svg)](https://github.com/DRM3Labs-OSS/drm3-vault/actions/workflows/ci.yml)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-10b981?style=flat-square)](#why-drm3vault)
[![Node >=24](https://img.shields.io/badge/node-%3E%3D24-3b82f6?style=flat-square)](#quick-start)
[![Platforms](https://img.shields.io/badge/platforms-macOS%20%7C%20Windows%20%7C%20Linux-6366f1?style=flat-square)](docs/product/platforms-and-setup.md)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-64748b?style=flat-square)](LICENSE)

---

## Why `@drm3/vault`?

Plaintext `.env` files were designed for a world where only you read your laptop. The moment an AI coding agent (`Claude Code`, `Cursor`, `Codex`, `Antigravity`) opens your workspace, every billing key, registrar key, and signing seed on disk is one file read away from the prompt context.

`@drm3/vault` replaces `.env` files with **Git-native X25519 + AES-256-GCM envelopes** where **every key's access policy lives inside the ciphertext**:

- **Zero servers, zero npm dependencies:** Runs purely on Node.js `>= 24` built-ins (`node:crypto`, `node:http`, `node:test`). No SaaS control plane, no monthly seat tax, no transitive supply-chain packages.
- **Native OS keychains & biometrics:**
  - **macOS:** Keychain (`/usr/bin/security`) + native Touch ID (`DRM3 Vault.app`).
  - **Windows 10/11:** Windows Credential Manager (`advapi32.dll` via PowerShell stdin, never argv) + **Windows Hello** (with interactive console fallback).
  - **Linux:** Freedesktop Secret Service (`secret-tool`) + PAM/`fprintd` or `/dev/tty`.
  - **Headless / CI:** Portable mode-`0600` `--identity <key-file>`.
- **Ciphertext-enforced AI-agent boundary:** Keys carry encrypted `caller` (`agent-ok`, `human`, `ci`) and `tier` (`read`, `write`, `deploy`, `spend`, `root-crypto`) policies. Agent environments are automatically blocked from human prompts and withheld from `human`, `spend`, and `root-crypto` secrets — even if plaintext `schema.json` is tampered with.
- **Phantom-token egress proxy (`vk run --proxy`):** A key with an egress host list reaches the child process as a random stand-in. A `127.0.0.1` proxy swaps in the value only inside requests to that key's hosts, over TLS checked against Node's bundled roots, under a per-run CA that X.509 name constraints limit to those hosts. Agent sessions always get the stand-in.
- **Hierarchical scopes & hard root isolation:** Inheritance flows top-down (`platform` → `platform/ops` → `platform/ingest/feeds`), while distinct top-level roots (`enterprise/partner-a`) never inherit from `platform`.
- **Multi-recipient by default (`min_recipients >= 2`):** Every `(scope, env)` file is sealed to at least two X25519 identities (owner + recovery, plus any synced devices via `vk device`), with `(scope, env)` AAD binding preventing cross-environment ciphertext swaps.
- **Hardened localhost Inspector (`vk ui`):** Ephemeral `127.0.0.1` web UI with `Host` DNS-rebinding guard, strict CSP, `HttpOnly; SameSite=Strict` cookie + CSRF token, lazy per-key reveal, inline rotation, and live **Owner / AI Agent / Contractor** role simulation.

![How @drm3/vault holds a secret: the store holds ciphertext, your machine opens it, and values go only where a key's policy allows](docs/architecture/img/vault-at-a-glance.svg)

---

## Inside the Inspector UI (`vk ui`)

Run `npm run demo-ui` to launch the Inspector immediately over a synthetic demo store — no real keys or biometric setup required.

### Scope Cards & Hierarchical Tree (Owner View)
Browse inherited vs. local keys, inspect fingerprints (`fp:...`), Peek / Copy / Update values in place, and track expiry and rotation status at a glance.

![DRM3 Vault Inspector — Scope Cards view showing hierarchical scope tree and tactile value wells](docs/product/img/ui-scope-cards.png)

### Live AI-Agent Policy Boundary Simulation
Switch **View as → AI Agent** to verify exactly what an autonomous coding agent sees: `agent-ok` operational keys remain accessible, while `human`, `spend`, and `root-crypto` secrets are **explicitly withheld** from the ciphertext.

![DRM3 Vault Inspector — AI Agent role simulation withholding human, spend, and root-crypto keys](docs/product/img/ui-agent-boundary.png)

### Global Keys Inventory & Sync Blast Radius
Flip to **Keys Only (Rows)** for a flat deduplicated inventory across all scopes, or **Sync & Usage** to see KPI totals, cross-scope inheritance blast radius, and Cloudflare Worker sync/drift status.

| Global Keys Table (`Keys Only · Rows`) | Blast Radius & Sync (`Sync & Usage`) |
|---|---|
| ![Keys Only table view](docs/product/img/ui-keys-table.png) | ![Sync & Usage KPI and blast radius view](docs/product/img/ui-sync-usage.png) |

---

## How the AI-Agent Boundary Works

```mermaid
flowchart LR
    Store["Git Vault Store<br/>scopes/&lt;scope&gt;/&lt;env&gt;.vk.json<br/>(X25519 + AES-256-GCM)"]
    OS["OS Keychain<br/>macOS · Windows · Linux"]
    VK["vk run / vk ui<br/>Decrypts in memory &amp; reads<br/>policy from ciphertext"]
    Agent["AI Coding Agent<br/>(Claude Code, Cursor, Codex, Antigravity)"]
    Human["Human Owner<br/>(Touch ID · Windows Hello · PAM)"]

    Store --> VK
    OS --> VK
    VK -- "caller=agent-ok &amp; tier≠spend/root-crypto" --> Agent
    VK -. "WITHHELD: human / spend / root-crypto" .-x Agent
    VK -- "Biometric / PAM verified" --> Human
```

---

## How It Compares

| Capability | Plain `.env` | `age` / Git-Encrypted Files | Hosted SaaS Vaults | `@drm3/vault` (`vk`) |
|---|---|---|---|---|
| Zero servers / works offline | Yes | Yes | No | **Yes** |
| Zero npm dependencies | N/A | Go binary | SDK + CLI | **Yes (Node >= 24)** |
| Encrypted at rest in Git | No | Yes | Remote DB | **Yes (X25519 + AES-256-GCM)** |
| Ciphertext-enforced AI-agent boundary | No | No | Token-based | **Yes (`caller` + `tier` in ciphertext)** |
| Native Touch ID / Windows Hello / PAM | No | No | Paid / SSO | **Yes (built-in)** |
| Hierarchical scopes + hard root isolation | No | No | Manual | **Yes** |
| Ephemeral localhost Inspector UI | No | No | Web console | **Yes (`vk ui`, strict CSP)** |
| Child process never holds the value (egress-bound stand-ins) | No | No | No | **Yes (`vk run --proxy`)** |
| Cloudflare Workers push & secret harvest | No | No | Push only | **Yes (`push-cf` + `harvest-cf`)** |

---

## Quick Start (60 seconds)

### 1. Try the synthetic demo right now (zero setup)
```bash
git clone https://github.com/DRM3Labs-OSS/drm3-vault.git
cd drm3-vault
npm run gate      # LOC cap, docs, public-surface check, 72 tests, demo verification
npm run demo-ui   # opens the Inspector UI over synthetic demo keys
```

### 2. Install `vk` globally
```bash
npm install -g @drm3/vault
# Or from a local checkout:
npm link
```

### 3. Create your encrypted vault store
**macOS / Linux:**
```bash
vk init --store ~/vault-store --keychain acme-vault/prod
export VK_STORE=~/vault-store

echo "your-secret" | vk set platform:prod API_TOKEN \
  --caller agent-ok --tier write \
  --owner "Platform Team (ops@acme.example)" \
  --desc "Primary API token"

vk ui
```

**Windows (PowerShell):**
```powershell
vk init --store "$HOME\vault-store" --keychain acme-vault/prod
$env:VK_STORE = "$HOME\vault-store"

"your-secret" | vk set platform:prod API_TOKEN `
  --caller agent-ok --tier write `
  --owner "Platform Team (ops@acme.example)" `
  --desc "Primary API token"

vk ui
```

> Full platform instructions (macOS Touch ID helper, Windows Credential Manager + Windows Hello, Ubuntu `libsecret-tools` + PAM, and multi-OS device sync) are in [`docs/product/platforms-and-setup.md`](docs/product/platforms-and-setup.md).

---

## Command Reference

| Command | What it does |
|---|---|
| `vk ui [--no-open]` | Unlock via Touch ID / Windows Hello / PAM and open the `127.0.0.1` Inspector UI (auto-locks after 10 min idle). |
| `vk init [--keychain <svc>]` | Initialize a new store with owner + recovery X25519 recipients (`min_recipients: 2`). |
| `vk set <scope:env> <KEY>` | Read a secret from stdin, validate `shape`, encrypt into `<scope>/<env>.vk.json`, and update `schema.json`. |
| `vk run <scope:env> --keys K1,K2 -- <cmd>` | Inject only policy-allowed keys into a child process's env without writing plaintext to disk. |
| `vk run <scope:env> --keys K1,K2 --proxy -- <cmd>` | Give the child a phantom per key instead of its value; a localhost egress proxy puts the value into requests to that key's egress hosts only, over verified TLS. Agent sessions get phantoms for every key with an egress list. |
| `vk describe [scope]` | List scopes or inspect the non-secret `schema.json` contract. |
| `vk inspect [KEY] [--env prod]` | Non-secret custody dossier (`owner`, `origin_source`, `issuer`, `fingerprint`, `sync`, `history[]`). |
| `vk meta <scope:env> <KEY>` | Update `desc`, `note`, `owner`, `issuer`, `caller`, `tier`, or `egress` in place without re-entering the secret. |
| `vk rotate <scope:env> <KEY>` | Rotate a secret from stdin, log `prev_fingerprint -> fingerprint`, and flag synced targets as `drifted`. |
| `vk audit [--all] [--json]` | Key hygiene report: purpose, issuer, holder, deployed targets, last served, last rotated, and gaps. |
| `vk verify` | Verify every encrypted envelope decrypts with valid `(scope, env)` AAD binding. |
| `vk import-dotenv` / `vk diff-dotenv` | Non-destructive shadow import from `.env` and key-name parity check (never prints values). |
| `vk move-dotenv-key` / `vk retire-dotenv` | Migrate one key or an entire `.env` file out to the vault with round-trip verification before unlink. |
| `vk push-cf <scope:env> --worker <n> [--bulk]` | Push decrypted secrets from memory to Cloudflare Workers, bounce active deployment, and record HMAC sync state. |
| `vk harvest-cf` / `vk recover` | Seal a Cloudflare Worker's live secrets back to the vault's public keys (`harvest-cf`, agent-safe) and take them into scopes (`recover`, human-only). |
| `vk wallet new <scope:env> <NAME>` | Generate an Ethereum wallet in memory (secp256k1 + EIP-55 Keccak-256), seal the private key to the vault, and print only the address. |
| `vk recovery export [--keep]` | Human-only biometric-gated export of the recovery identity for offline storage (paper / encrypted drive) and removal from local Keychain. |
| `vk device init\|add\|remove\|list` | Share one vault across macOS, Windows, and Linux machines using per-device Keychain identities and public join codes (`vkjoin1_...`). |

---

## Documentation

| Guide | What you'll learn |
|---|---|
| **[Architecture Overview](docs/architecture/overview.md)** | The complete system on one page — 2 SVG diagrams and 11 Mermaid diagrams. |
| **[Design Heritage & Lineage](docs/architecture/design-heritage.md)** | Where `@drm3/vault` came from (`age`, git-encrypted configs, OS keychains, AI-agent threat model) and why it has zero dependencies. |
| **[Envelope & Scopes Spec](docs/architecture/envelope-and-scopes.md)** | Byte-level X25519 + HKDF-SHA256 + AES-256-GCM wire format, AAD binding, and scope inheritance rules. |
| **[Threat Model](docs/architecture/threat-model.md)** | Every threat, the control that answers it, the exact test that holds it, and honest design limits. |
| **[Cross-Platform Setup](docs/product/platforms-and-setup.md)** | macOS, Windows 10/11, Ubuntu/Linux, headless CI, and multi-device onboarding. |
| **[Gradual `.env` Migration](docs/product/gradual-migration.md)** | Retiring `.env` files one key or one service at a time with zero downtime. |

---

## License

Apache-2.0 — Copyright 2026 DRM3 Labs Corp. See [`LICENSE`](LICENSE).
