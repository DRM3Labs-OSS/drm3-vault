# Cross-Platform Setup: macOS, Windows, and Linux

> **Status: LIVE** - 2026-12-17. Installing and running `@drm3/vault` (`vk`) with native OS credential storage and human
> authentication on macOS, Windows 10/11, Ubuntu / Linux, and headless CI hosts.

## Platform matrix

| Platform | Keychain adapter (`--keychain`) | Human gate (`vk ui`, `spend`, `recover`, `device`) | Serve log default |
|---|---|---|---|
| **macOS** | Keychain (`/usr/bin/security`) | Native Touch ID (`DRM3 Vault.app`, cached in `~/.cache/drm3-vault`) | `~/.local/state/drm3-vault/uses.jsonl` |
| **Windows 10 / 11** | Windows Credential Manager (`advapi32.dll` via PowerShell stdin — never argv) | Windows Hello (`UserConsentVerifier`), automatic console fallback (`VK_WIN_AUTH=tty`) | `%LOCALAPPDATA%\drm3-vault\uses.jsonl` |
| **Ubuntu / Linux** | Freedesktop Secret Service (`libsecret-tools` `secret-tool`) | PAM via `sudo -k` (password or `pam_fprintd` fingerprint; immediately cleared with `sudo -K`) or `VK_LINUX_AUTH=tty` | `~/.local/state/drm3-vault/uses.jsonl` |
| **Headless / CI** | Mode-`0600` `--identity <key-file>` | Non-interactive callers use `agent-ok` / `ci` scopes; `human` and `spend` keys stay withheld | `VK_USES_LOG` override |

---

## 1. macOS

**Requirements:** Node.js `>= 24`, Xcode Command Line Tools (`xcode-select --install`, used once to compile the cached
Touch ID helper `DRM3 Vault.app`).

```bash
npm install -g @drm3/vault
vk init --store ~/vault-store --keychain acme-vault/prod
export VK_STORE=~/vault-store
vk ui
```

On first launch, `vk ui` compiles and ad-hoc signs a tiny headless Swift app bundle at
`~/.cache/drm3-vault/auth-v1/DRM3 Vault.app` (`LSUIElement=true`) so macOS displays a clean native Touch ID prompt:
*"DRM3 Vault is trying to unlock the Inspector UI."* Subsequent unlocks launch in ~15 ms.

---

## 2. Windows 10 / 11

**Requirements:** Node.js `>= 24` and built-in Windows PowerShell (`powershell.exe`, included in every stock Windows
10/11 installation). No external modules, no WSL required, and no `node-gyp`.

```powershell
npm install -g @drm3/vault
vk init --store "$HOME\vault-store" --keychain acme-vault/prod
$env:VK_STORE = "$HOME\vault-store"
vk ui
```

- **Credential storage:** `vk init --keychain` stores your owner and recovery identities in **Windows Credential
  Manager** under Generic Credentials (`drm3-vault:<service>/<role>`). Secret payloads are streamed over PowerShell
  `stdin`, never passed on the command line.
- **Human authentication:** `vk ui`, `vk recover`, `vk device`, and `spend`-tier `vk run` invoke **Windows Hello**
  (PIN, fingerprint, or face recognition via WinRT `UserConsentVerifier`). If Windows Hello is not configured on the
  machine, `vk` falls back to an interactive console confirmation (or set `$env:VK_WIN_AUTH = "tty"` explicitly).
- **Persistent `VK_STORE`:** Add `$env:VK_STORE = "$HOME\vault-store"` to your PowerShell `$PROFILE`, or set it once
  in User Environment Variables (`setx VK_STORE "%USERPROFILE%\vault-store"`).
- **Piping values on PowerShell:**
  ```powershell
  "your-secret-value" | vk set platform:prod API_TOKEN --caller agent-ok --tier write --desc "Primary API token"
  ```

---

## 3. Ubuntu / Debian / Linux

**Requirements:** Node.js `>= 24`, plus `libsecret-tools` if you use `--keychain`:

```bash
sudo apt update && sudo apt install -y libsecret-tools
npm install -g @drm3/vault
vk init --store ~/vault-store --keychain acme-vault/prod
export VK_STORE=~/vault-store
vk ui
```

- **Human authentication:** By default, Linux uses `sudo -k` (which triggers PAM — supporting passwords and
  `pam_fprintd` fingerprint readers) and immediately runs `sudo -K` so no root timestamp remains cached.
- **Non-sudo accounts:** Set `export VK_LINUX_AUTH=tty` to confirm directly on `/dev/tty`.
- **Headless servers:** Omit `--keychain` and pass `--identity /secure/path/owner.key` (mode `0600`).

---

## 4. Sharing one vault across Mac, Windows, and Linux (`vk device`)

Every machine keeps its own X25519 private key in its own OS keychain — **private keys never cross the network**:

1. **On the new machine** (Mac, Windows, or Linux):
   ```bash
   git clone <your-private-vault-store-repo> ~/vault-store
   export VK_STORE=~/vault-store
   vk device init --label "work-windows-laptop"
   ```
   This creates an identity in that machine's OS keychain and prints a public join code (`vkjoin1_...`) plus a human
   verification fingerprint (`3F2A-91C0-7B44-E812`).
2. **On an existing authorized machine:**
   ```bash
   vk device add vkjoin1_...
   ```
   Verify the fingerprint matches, approve the biometric prompt, and push the updated envelopes (`git push`).
3. **Back on the new machine:**
   ```bash
   git pull && vk verify
   ```
   Every envelope now decrypts locally. If a laptop is lost or retired, run `vk device remove <id>` from any authorized
   machine to re-seal every envelope under a fresh data key without the lost device.
