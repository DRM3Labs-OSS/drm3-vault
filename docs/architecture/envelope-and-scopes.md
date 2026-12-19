# Envelope Format, Scope Inheritance, and Contract vs. Custody

> **Status: LIVE** - 2026-12-18 (section 4, egress lists and phantoms, v0.14.0). 2026-12-16 (item 8, the wallet bundle, v0.12.0; the one-page picture is [`overview.md`](overview.md)). 2026-12-14 (items 5 and 7, a second Mac, v0.10.0; item 6, the harvest bundle, v0.9.0). 2026-12-13. Describes `@drm3/vault` (`vk`) as implemented in `lib/crypto.ts`, `lib/store.ts`, `lib/resolve.ts`, `lib/dossier.ts`, `lib/keychain.ts`, `lib/device.ts`, and `lib/ui-server.ts`. The key page (`lib/audit.ts`, `lib/key-uses.ts`) is in the README.

## 1. Cryptographic Envelope (`drm3-vault-envelope/v1`)

Each `<scope>/<env>.vk.json` file is an independent JSON envelope:

1. A fresh 256-bit random Data Encryption Key (`dek`) encrypts the JSON payload (`scope_note` + `keys`) using `AES-256-GCM` with a 96-bit random nonce and Additional Authenticated Data:
   `AAD = {"format":"drm3-vault-envelope/v1","scope":"<scope>","env":"<env>"}`.
2. For each authorized recipient `(id, pub)` whose `vault.json` rules cover `(scope, env)`:
   - Generate an ephemeral `X25519` keypair.
   - Compute `shared = X25519(ephPriv, recipientPub)`.
   - Derive a 256-bit wrap key with `HKDF-SHA256(ikm=shared, salt=ephPubRaw, info="drm3-vault-wrap/v1:<id>")`.
   - Wrap `dek` with `AES-256-GCM` using a fresh 96-bit nonce and the same `AAD`.
3. `dek` and wrap keys are zeroed in `finally` blocks immediately after use.
4. `decryptEnvelope` verifies `envelope.scope === expectedScope && envelope.env === expectedEnv` AND binds `AAD` from the caller's expected `(scope, env)`. Swapping `local.vk.json` into `prod.vk.json` fails GCM authentication even if headers are rewritten.
5. For real Keychain-backed stores (`vault.json` `keychain_service`), both `owner` and `recovery` X25519 identities live in macOS Keychain (`<service>/owner` and `<service>/recovery`) with zero `.key` files on disk. The slot `<service>/owner` holds the identity of the Mac it is on: the vault's owner key (id `owner`) on the first Mac, the Mac's own device key (id `device-...`) on a Mac added with `vk device` (item 7), so every reader of the slot works on either Mac.
6. A harvest bundle (`harvests/<worker>/*.json`, `vk harvest-cf`) carries the same envelope, made in the Worker with WebCrypto by `lib/harvest-core.ts`, byte for byte the same construction. Its AAD `env` is `harvest:<env>:<worker>`, so a bundle never opens as a scope file and never as another Worker's bundle. Inside it, `drm3-vault-harvest/v1` names the Worker, scope, env and run id, which `vk recover` checks against the bundle before it takes a value in.
7. **A second Mac** (`vk device`, `lib/device.ts`). The new Mac makes its own X25519 identity in its own Keychain and prints a join code (`vkjoin1_` + base64url of `{v, id, label, pub}`; no private key) and a fingerprint (the first 16 hex of SHA-256 over the `vkpub1_` string, in four groups). A Mac that opens the vault opens each envelope's DEK with its own stanza, checks that the DEK authenticates the ciphertext, and appends one stanza for the new Mac made the same way as item 2; the ciphertext, nonce, tag and the other stanzas are not touched. It does this for every `scopes/**/<env>.vk.json` and every harvest bundle, writes the files first and `vault.json` last (role `device`, rules `*`), and refuses before writing anything if any file does not open. Removing a Mac seals each file it was in again under a fresh DEK to the remaining recipients.
8. **A wallet bundle** (`vk wallet new`, `lib/wallet.ts`). The same bundle format as item 6, with `kind` and `worker` both `wallet` and the AAD env `harvest:<env>:wallet`. Its payload holds two names: the private key (`0x` + 64 hex) and its EIP-55 address, derived with secp256k1 (`node:crypto` ECDH) and Keccak-256 (`lib/keccak.ts`; the original Keccak padding, not SHA3-256's). The bundle's public fields repeat the address and the two names. `vk recover` takes a wallet bundle whole or not at all: it files the key caller `human`, tier `spend`, and the address caller `agent-ok`, tier `read`, and holds both back if either name is already in the scope or above it.

## 2. Hierarchical Scope Resolution & Trust Roots

- Top-level roots are strictly disjoint: `commons/...` never inherits from `enterprise/...`, and `enterprise/partner-a` never inherits from `commons`.
- Within a root, `ancestorChain("commons/ops")` evaluates `["commons", "commons/ops"]` for a single `env` (`prod` or `local`), so `commons/ops:prod` inherits `CLOUDFLARE_OPS_TOKEN` from `commons:prod` while adding `OPS_READ_KEY` locally.
- When a child scope redefines a key from an ancestor:
  - `origin` becomes `{ type: "override", fromScope, overridesScope }`.
  - `desc` and `shape` inherit automatically from the parent if left blank on the child.
  - `override_note` explains *why* the child diverges from the parent.

## 3. Contract (`desc`) vs. Custody (`note`, `owner`, `origin_source`, `history[]`)

| Layer | Stored in | Visible to agents? | Fields |
|---|---|---|---|
| **Contract** | `schema.json` (generated read-only projection) + inside `.vk.json` | Yes (`vk describe`) | `scope`, `desc`, key `desc`, `shape`, `caller`, `tier`, `egress`, `envs_present` |
| **Provenance Dossier** | Inside encrypted `<env>.vk.json` only | Metadata only via `vk inspect` (`note` withheld from agents) | `fingerprint`, `owner`, `origin_source`, `issuer`, `expires_at`, `sync`, `used_in_scopes`, `history[]` |
| **Custody & Secret** | Inside encrypted `<env>.vk.json` only | `note` hidden; `value` only injected into `agent-ok` subprocesses | `value`, `scope_note`, `note`, `override_note` |

Runtime resolution (`resolveScope`) enforces `caller` and `tier` **solely from the decrypted `.vk.json` payload**, never from `schema.json`.

## 4. Egress lists and phantoms (`vk run --proxy`)

A key's `egress` is a list of the hosts its value may be sent to. It is sealed in the envelope with the value and
projected into `schema.json` for reading; `vk run` takes it from the opened envelope only. `vk set`, `vk meta` and
every other write refuse an entry that does not parse (`invalid_egress_entry`).

| Entry | Matches |
|---|---|
| `api.example.com` | `api.example.com` on port 443 |
| `api.example.com:8443` | `api.example.com` on port 8443 |
| `*.example.com` | any name below `example.com` (`eu.example.com`, `a.b.example.com`) on port 443, never `example.com` itself |
| `https://api.example.com` | the same as `api.example.com` |

Refused: an IP address, a path, a scheme other than `https`, and a single label other than `localhost`. Names are
matched case-blind, with a trailing dot dropped.

A **phantom** is `vkph_` followed by 43 base64url characters (256 random bits), made for one key in one run and held
only by that run's proxy. In a request inside a tunnel to a listed host, the proxy replaces each phantom of a key
whose list names the host and port with its value: percent-encoded in the request target, as is in a header, and
inside the decoded `user:password` of `Authorization: Basic`. A value holding CR, LF or NUL cannot be put in a header
and stops the run before it starts (`proxy_value_unsafe`).

The run's CA certificate (X.509 v3, ECDSA P-256 with SHA-256) carries `basicConstraints` (CA, path length 0),
`keyUsage` (`keyCertSign`, `cRLSign`) and critical `nameConstraints`: one permitted `dNSName` subtree per listed host
(for `*.example.com`, `example.com`) and excluded `iPAddress` subtrees `0.0.0.0/0` and `::/0`. A leaf is issued per
host on first use, valid for one day, with the host as its only `subjectAltName` and `serverAuth` as its only extended
key usage. Each serve made through the proxy is logged with `"via": "proxy"`.
