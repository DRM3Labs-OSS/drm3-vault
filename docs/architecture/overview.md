# How the vault works

> **Status: LIVE** - 2026-12-16. The architecture of `@drm3/vault` (`vk`) 0.12 on one page: what holds a
> secret, the store, the envelope, scopes, who is given a key, each flow, and where the trust ends. Byte-level
> detail is in [`envelope-and-scopes.md`](envelope-and-scopes.md); each threat with its control and its test is in
> [`threat-model.md`](threat-model.md). The diagrams are SVG files in [`img/`](img/) and Mermaid blocks in this page.

## 1. In one picture

![The store holds ciphertext, this Mac opens it, and values go only where a key's policy allows](img/vault-at-a-glance.svg)

Three rules carry the design.

1. **A value is opened only in memory**, inside `vk`, on a machine that holds a recipient's identity. The store, its
   git remote, `schema.json`, the serve log and every output print names, counts and fingerprints, never a value.
2. **Every file is sealed to two recipients or more**: the machine's own identity and a recovery identity, plus each
   Mac added with `vk device`. A write below `min_recipients` (2) is refused.
3. **Policy travels inside the ciphertext.** Each key carries a `caller` and a `tier`. `vk` reads them from the opened
   envelope, never from the public `schema.json`, so editing that file grants nothing.

## 2. The parts

```mermaid
flowchart TB
  CLI["bin/vk-cli.ts: the vk command<br/>parses it, finds the store and the identity"]

  subgraph Commands["Command handlers"]
    direction LR
    OPS["cli-ops.mjs<br/>inspect, meta, rotate,<br/>.env moves, push-cf"]
    HAR["cli-harvest.ts<br/>harvest-cf, recover"]
    DEV["cli-device.ts<br/>device init, add, remove"]
    WAL["cli-wallet.ts<br/>wallet new"]
    UIS["ui-server.ts<br/>vk ui on 127.0.0.1"]
  end

  subgraph Core["Core: no I/O beyond the store"]
    direction LR
    RES["resolve.mjs<br/>scope chain and policy"] --> STO["store.mjs<br/>files, recipients, schema"] --> CRY["crypto.ts<br/>seal and open envelopes"]
  end

  subgraph Machine["This machine"]
    direction LR
    KC["keychain.mjs<br/>Keychain or Secret Service"]
    BIO["biometric.mjs<br/>Touch ID or PAM, agent detection"]
    USE["key-uses.ts<br/>serve log"]
  end

  CF["cloudflare.ts, harvest-cf.ts<br/>the Cloudflare API"]

  CLI --> Commands
  CLI --> Machine
  Commands --> Core
  Commands --> CF
```

| Module | Job |
|---|---|
| `bin/vk-cli.ts` | The `vk` command: parses arguments, finds the store (`--store`, then `$VK_STORE`, then `.`) and the identity, runs `init`, `set`, `describe`, `run`, `ui`, `verify`, `audit`, and hands the rest to the handlers. |
| `lib/crypto.ts` | The envelope: X25519, HKDF-SHA256, AES-256-GCM; identities (`vkpub1_`, `vksec1_`); value fingerprints. |
| `lib/store.mjs` | Reads and writes `vault.json`, scope files and envelopes; picks the recipients each scope is sealed to; writes the public `schema.json`. |
| `lib/resolve.mjs` | Walks a scope's chain, merges inherited keys, and applies `caller` and `tier` from the opened envelope; `vk verify`. |
| `lib/keychain.mjs`, `lib/keychain-win.ts` | Keeps an identity in macOS Keychain (`/usr/bin/security`), Windows Credential Manager (`advapi32.dll`), or Linux Secret Service (`secret-tool`). |
| `lib/biometric.mjs`, `lib/biometric-win.ts` | The human unlock (Touch ID on macOS, Windows Hello / TTY on Windows, PAM / TTY on Linux) and the agent detector. |
| `lib/cli-recovery.ts` | `vk recovery export`: human-only export of the recovery identity for offline storage, then removal from the local Keychain. |
| `lib/key-uses.ts`, `lib/audit.ts` | The serve log and the key page (`vk audit`): purpose, issuer, holder, deployments, last served, gaps. |
| `lib/dossier.mjs`, `lib/cli-ops.mjs` | Metadata, rotation, `unset`; the `.env` moves (`lib/dotenv.mjs`, `lib/dotenv-retire.mjs`). |
| `lib/cloudflare.ts` | `vk push-cf`: sets a scope's values as a Worker's secrets and stamps each key's sync state. |
| `lib/harvest*.ts`, `lib/recover*.ts` | `vk harvest-cf` (a Worker seals its own secrets back) and `vk recover` (takes sealed bundles into scopes). |
| `lib/wallet.ts`, `lib/keccak.ts` | `vk wallet new`: an Ethereum key made and sealed in one step, with its EIP-55 address. |
| `lib/device.ts` | `vk device`: the same vault on another Mac, each Mac with its own identity. |
| `lib/ui-*.ts`, `lib/ui-*.mjs` | The Inspector: the localhost server and the page it serves under a strict CSP. |

## 3. The store

A store is a folder, kept in git and pushed to a private remote. Nothing in it opens without a recipient's identity.
Identities are never in the store: a Keychain-backed vault keeps them in the OS keychain.

```text
vault-store/
├── vault.json                 recipients: id, role, public key, and the scopes and envs each may open
├── schema.json                the public projection: scope and key names, desc, shape, caller, tier
├── scopes/
│   └── platform/
│       ├── scope.json         the scope's public description
│       ├── prod.vk.json       the envelope for platform:prod
│       └── ops/
│           ├── scope.json
│           └── prod.vk.json   the envelope for platform/ops:prod
└── harvests/
    ├── <worker>/<run>.json    a Worker's secrets, sealed by the Worker (vk harvest-cf)
    └── wallet/<run>.json      a new wallet, sealed by vk wallet new
```

## 4. One envelope

![A fresh data key seals the payload; each recipient gets that key wrapped to its own public key](img/envelope.svg)

Every scope and env is its own file and its own envelope (`drm3-vault-envelope/v1`). Each write makes a new data key.
The `(scope, env)` pair is in the AAD of the payload and of every wrapped key, so a file renamed or copied to another
scope or env fails authentication. A harvest or wallet bundle uses the same envelope with the AAD env
`harvest:<env>:<source>`, so a bundle never opens as a scope file.

## 5. Scopes and inheritance

A scope is a path. A scope reads every key of the scopes above it in the same env and may override one. Two
top-level roots never share anything.

```mermaid
flowchart TD
  P["platform : prod<br/>API_TOKEN, ACCOUNT_ID"]
  PO["platform/ops : prod<br/>OPS_TOKEN<br/>reads API_TOKEN, ACCOUNT_ID"]
  PI["platform/ingest : prod<br/>API_TOKEN, an override<br/>reads ACCOUNT_ID"]
  PIF["platform/ingest/feeds : prod<br/>FEED_KEY<br/>reads the override"]
  E["enterprise/partner-a : prod<br/>PARTNER_KEY only"]

  P --> PO
  P --> PI
  PI --> PIF
  P -. "never inherited" .- E
```

- `platform/ops:prod` reads `platform:prod` and `platform/ops:prod`, never `platform/ops:local`.
- An override records where it comes from (`origin.type: override`) and why (`override_note`); an empty `desc` or
  `shape` is taken from the parent.
- A recipient whose rules cover only a subtree (`platform/ingest`) opens that subtree. The scopes above it stay
  ciphertext to it, and their keys are listed as withheld (`encrypted_above_subtree`).

## 6. Who is given a key

Each key has a `caller` (`agent-ok`, `human`, `ci`) and a `tier` (`read`, `write`, `deploy`, `spend`, `root-crypto`).
The process asking is an agent when its environment names one (`CLAUDECODE`, `CODEX_SANDBOX`, `CURSOR_AGENT`,
`ANTIGRAVITY_AGENT`, or `VK_CALLER=agent`).

```mermaid
flowchart TD
  A["vk run scope:env --keys NAME"] --> B{"Is the process an agent?"}
  B -- yes --> C{"Key caller is agent-ok<br/>and tier is not root-crypto?"}
  C -- no --> W1["Withheld: human_only"]
  C -- yes --> D{"Tier is spend?"}
  D -- yes --> W2["Withheld: spend_requires_touch_id"]
  D -- no --> S1["Served"]
  B -- no --> E{"Run as human, the default,<br/>for a spend key on a real store?"}
  E -- yes --> F["Touch ID or PAM"]
  F -- approved --> S2["Served"]
  E -- no --> S2
```

| Key's tier | Key's caller | Asked by an agent | Asked from your Terminal |
|---|---|---|---|
| `read`, `write`, `deploy` | `agent-ok` | served | served |
| `read`, `write`, `deploy` | `human` or `ci` | withheld | served |
| `spend` | any | withheld | served after Touch ID or PAM |
| `root-crypto` | any | withheld | served |

A withheld key stops the command (`policy_withheld: NAME`); `vk` never starts it with a key missing. `--caller ci`
outside an agent session is served like a human run, without the Touch ID step.

## 7. The flows

### Run a command with keys

```mermaid
sequenceDiagram
  autonumber
  actor You
  participant vk
  participant KC as Keychain
  participant Store
  participant Cmd as Your command
  You->>vk: vk run app:prod --keys A,B -- npm start
  vk->>vk: is this an agent session?
  vk->>KC: read this machine's identity
  KC-->>vk: X25519 private key
  vk->>Store: read app:prod and each scope above it
  Store-->>vk: envelopes
  vk->>vk: open in memory, merge, apply caller and tier
  opt a spend key, run as human, on a real store
    vk->>You: Touch ID or PAM
    You-->>vk: approved
  end
  vk->>vk: append the key names to the serve log
  vk->>Cmd: start it with A and B as environment variables
  Note over vk,Cmd: no value is written to disk
```

### Open the Inspector

```mermaid
sequenceDiagram
  actor You
  participant vk as vk ui
  participant Br as Browser
  You->>vk: vk ui (refused in an agent session)
  vk->>You: Touch ID or PAM
  You-->>vk: approved
  vk->>vk: listen on 127.0.0.1, a free port
  vk->>Br: open /auth/token
  Br->>vk: GET /auth/token
  vk-->>Br: HttpOnly SameSite=Strict cookie, redirect to /
  Br->>vk: GET /api/tree
  vk-->>Br: scopes and key metadata, no values
  Br->>vk: POST /api/reveal with the cookie and X-VK-CSRF
  vk-->>Br: one value
  Note over vk: Lock and Exit, or 10 minutes idle, closes the server
```

Every request must name `Host: 127.0.0.1:<port>` exactly (a DNS-rebinding guard), and the page runs under
`Content-Security-Policy: default-src 'none'; script-src 'self'`.

### Take a Worker's secrets back

Cloudflare never returns a Worker secret's value, but the Worker can read its own. `vk harvest-cf` asks it to seal
them to the vault's public keys; `vk recover` takes them in.

```mermaid
sequenceDiagram
  autonumber
  participant H as vk harvest-cf
  participant CF as Cloudflare API
  participant V as One-off version at 0%
  participant Store
  H->>CF: read the Worker, its secret names and its exports
  H->>CF: upload a version with the same secret bindings and a stub per export
  H->>CF: deploy it at 0% beside the base version at 100%
  H->>V: request with the version override header and the run's token
  V-->>H: the secrets, sealed to the vault's public keys
  H->>CF: give the deployment back, base version alone at 100%
  H->>Store: save harvests/worker/run.json, mode 600
  Note over H,Store: no envelope was opened, so any caller may run this
```

Then, in your own Terminal:

```mermaid
sequenceDiagram
  autonumber
  actor You
  participant R as vk recover
  participant KC as Keychain
  participant Store
  You->>R: vk recover harvests (refused in an agent session)
  R->>Store: read every named bundle, refuse a file that is not one
  R->>You: one Touch ID or PAM prompt for the whole run
  R->>KC: read this machine's identity
  R->>R: open every bundle before writing any
  R->>Store: add, replace or mark synced, scope by scope
  R->>Store: note the recovery in each bundle
  Note over R,Store: nothing is written to the Worker
```

The one-off version answers only the run's 32-byte token (only its SHA-256 is in its code) and only for 15 minutes;
every other request gets an empty 404. A captured answer is ciphertext.

### Make a wallet

```mermaid
sequenceDiagram
  autonumber
  participant W as vk wallet new
  participant Store
  actor You
  participant R as vk recover
  W->>Store: read schema.json and vault.json, public data only
  W->>W: refuse a name the scope or a scope above it holds
  W->>W: make a secp256k1 key in memory, derive the EIP-55 address
  W->>Store: save harvests/wallet/run.json, sealed
  W-->>You: the address and the bundle path, never the key
  You->>R: vk recover the bundle (Touch ID)
  R->>Store: the key as caller human, tier spend
  R->>Store: the address as caller agent-ok, tier read
  Note over You,Store: fund the address only after the recover succeeds
```

### Add a second Mac

```mermaid
sequenceDiagram
  autonumber
  participant N as New Mac
  participant O as A Mac that opens the vault
  participant G as Store remote (git)
  N->>N: vk device init, its own identity in its own Keychain
  N-->>O: join code (id, label, public key) and fingerprint
  O->>O: vk device add, fingerprint shown in the Touch ID prompt
  O->>O: open and check every file first
  O->>G: one new stanza per file, vault.json last, then git push
  N->>G: git pull
  N->>N: vk verify and vk device list
```

A Mac is removed with `vk device remove <id>` from another Mac: every file it could open is sealed again under a new
data key to the others. It read every value until then, so rotate the keys that matter.

### A deployed key's sync state

```mermaid
stateDiagram-v2
  direction LR
  [*] --> InVault: set, import or recover
  InVault --> Synced: vk push-cf
  Synced --> Drifted: vk rotate
  Drifted --> Synced: vk push-cf
```

`vk push-cf` stamps the target with an HMAC fingerprint of the value, kept inside the envelope; the state is that
stamp compared with the current value. A harvest that finds the same value marks it synced. `vk audit` lists a
drifted key as a gap.

## 8. Where the trust ends

| Who | Sees names and policy | Sees values |
|---|---|---|
| The git remote, or anyone with a copy of the store | yes: `vault.json`, `schema.json` | no |
| An agent's process that uses `vk` | yes: `vk describe` | only `agent-ok` keys below `spend`, through `vk run` |
| You, at a Terminal | yes | yes, after Touch ID or PAM for `vk ui` and for `spend` keys |
| A Cloudflare Worker | its own secret names | its own secrets; a harvest answers ciphertext |
| A holder of the recovery identity | yes | every envelope |

What the design does not stop:

- **The caller policy is a guard on `vk`, not a sandbox.** On macOS the identity sits in a Keychain item that
  `/usr/bin/security` reads without a prompt, so any process running as the same user can read it the way `vk` does,
  and then open every envelope. The agent rules stop an agent that asks `vk`; they do not contain a process that
  reads the Keychain itself.
- **The recovery identity starts local until exported offline.** `vk init --keychain` puts it in `<service>/recovery`; run `vk recovery export` (human-only, biometric-gated) to print it once for paper or an encrypted offline drive and remove it from the local Keychain. Without `--keychain`, `vk init` writes `recovery.key` (mode `0600`) beside `owner.key` so you can move it offline immediately. A second machine added with `vk device` also survives single-laptop loss.
- **A value handed to a command is that command's.** It can print it, log it or send it on. `vk` records which keys
  it served and to which program, nothing more.
- **Git history keeps older files.** A key removed from a scope, or a Mac removed from the recipients, still opens
  the older copies in history; rotate the value.
