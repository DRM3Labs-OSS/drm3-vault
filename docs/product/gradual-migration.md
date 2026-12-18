# Gradual Migration Runbook (Synthetic Canary → Full `.env` Retirement)

> **Status: LIVE** - 2026-12-10. Incremental, zero-big-bang workflow for retiring flat `.env` files one key or service scope at a time.

## 1. Synthetic Verification First

```bash
npm run gate
npm run demo-ui
```

Open the printed `http://127.0.0.1:<port>/auth/<token>` URL to browse the synthetic demo tree (`fixtures/demo-store`), test collapsing/inheritance/overrides, and toggle **Owner / AI Agent / Contractor**.

## 2. Initialize a Keyring-Backed Store & Set `VK_STORE`

```bash
# Ubuntu / Debian desktop: ensure libsecret's secret-tool is installed first
# sudo apt install libsecret-tools

vk init --store ./vault-store --keychain acme-vault/prod
export VK_STORE=./vault-store
```

This creates two X25519 recipients (`owner` and offline `recovery`), stores their private keys in **macOS Keychain** or **Linux Secret Service (`secret-tool`)** (`zero .key files on disk`), and writes `vault.json` + `schema.json`. Put a tiny wrapper in `~/.local/bin/vk` (`export VK_STORE=...` + `exec node .../bin/vk.mjs "$@"`) so `vk` and `vk ui` resolve your store from any folder. (`vk init` itself ignores `$VK_STORE` so initializing a new vault never clobbers your default store.) On headless servers without a desktop keyring, omit `--keychain` and pass `--identity <path>` to a mode-`0600` key file.

## 3. Opening & Working in the Inspector UI (`vk ui`)

Run `vk ui` from a **human** terminal (AI agent terminals cannot invoke biometric or PAM unlock prompts):

- **macOS:** Compiles and ad-hoc signs a cached helper (`~/.cache/drm3-vault/auth-v1/DRM3 Vault.app`) once, then prompts Touch ID as **"DRM3 Vault is trying to unlock the Inspector UI."** Note: macOS dialog vibrancy blurs windows behind the prompt, so put a clean dark background behind Terminal when capturing public screenshots.
- **Ubuntu / Linux:** Prompts an interactive TTY check with `sudo -k` (password or `pam_fprintd` fingerprint) and clears the sudo ticket immediately (`sudo -K`), or set `VK_LINUX_AUTH=tty` to confirm via `/dev/tty` without sudo.
- **Browser session:** Opens `http://127.0.0.1:<port>/auth/<token>` (`--no-open` prints the URL only), exchanges it into an `HttpOnly` cookie, and redirects to `/`. Collapse/expand the Scope Tree, switch `prod`/`local` and `View as` (`Owner`, `AI Agent`, `Contractor`), check `Where Used`, click `Reveal` lazily per key, edit metadata/values inline, and click `Lock & Exit` when done.

## 4. Incremental & Full-File `.env` Migration Commands

```bash
# 1. Non-destructive shadow import & parity check (prints key names only, never values)
vk import-dotenv commons/ops:prod ./ops/.env
vk diff-dotenv commons/ops:prod ./ops/.env

# 2. Surgically move a single key out of a multi-key .env (verifies round-trip decryption before replacing line)
vk move-dotenv-key commons:prod ./.env CLOUDFLARE_OPS_TOKEN \
  --caller agent-ok --tier deploy --owner "Platform Team (ops@acme.example)" --desc "Scoped ops token"

# 3. Inspect non-secret custody & inheritance dossier across scopes
vk inspect CLOUDFLARE_OPS_TOKEN --env prod

# 4. Retire an entire .env file (auto-deduplicates identical ancestor keys, verifies every key resolves, unlinks .env)
vk retire-dotenv commons/billing:prod ./services/billing/.env \
  --owner "Billing Service (ops@acme.example)" --caller agent-ok --tier write

# Lock sensitive keys to human-only execution while leaving operational keys agent-ok:
vk meta commons/billing:prod STRIPE_SECRET_KEY --caller human --tier spend

# 5. Drop a redundant child key once promoted to an ancestor scope:
vk unset commons/billing:prod SHARED_API_TOKEN

# 6. Rotate cleanly (validates optional shape regex, logs prev_fingerprint -> fingerprint, marks targets drifted)
pbpaste | vk rotate commons:prod SHARED_API_TOKEN --reason "Quarterly roll"

# 7. Sync secrets directly from memory to Cloudflare Workers, bounce, and stamp cf:<worker> HMAC sync state:
vk push-cf commons/billing:prod --worker acme-billing --health https://billing.acme.example/health

# 8. Emergency rollback back to a mode-0600 .env if ever needed:
vk export-dotenv commons/billing:prod ./services/billing/.env
```
