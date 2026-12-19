# AGENTS.md: drm3-vault

A guide for anyone, person or coding agent, who builds, runs or changes `@drm3/vault` (`vk`). How the vault works is
in [`docs/architecture/overview.md`](docs/architecture/overview.md); read it first.

## Layout

| Path | What is there |
|---|---|
| `bin/vk.mjs`, `bin/vk-cli.ts` | The `vk` command. |
| `lib/` | Everything else: crypto, the store, scope resolution, the keychain and unlock adapters, each command's handler, the egress proxy of `vk run --proxy` and its per-run CA, and the localhost Inspector. One job per module; the table in the overview names each. |
| `test/` | `node:test` suites, one per area. Every value in them is synthetic (`SYNTH_*`). |
| `scripts/` | The checks (`check-loc`, `check-docs`, `check-public-surface`), the demo seeder, and the clean export. |
| `fixtures/demo-store/` | A synthetic demo store, written by `npm run demo-seed`; not tracked. |
| `docs/` | `architecture/` and `product/` only. |

## Build, run and test

No build step and no install: Node 24 or later runs the TypeScript sources directly.

```bash
npm run gate      # every check below, then the demo store's verification
npm test          # node --test
npm run demo-ui   # the Inspector over the synthetic demo store, no unlock needed
```

## The checks (`npm run gate`)

| Check | What fails it |
|---|---|
| `scripts/check-loc.ts` | A file under `bin/`, `lib/`, `scripts/` or `test/` over 250 lines. |
| `scripts/check-docs.ts` | A folder under `docs/` other than `architecture/` or `product/`, a file loose at `docs/` root, a page without a `Status:` line in its first 15 lines, or a relative link or image that does not resolve. |
| `scripts/check-public-surface.ts` | A packed file outside `bin/`, `lib/`, `README.md`, `LICENSE`, `package.json`; a home-folder path, an email address outside the example domains, or a string that looks like a live credential. With `--terms <file>`, a term from that file. |
| `node --test` | Any test. |
| `scripts/seed-demo.ts --verify` | The demo store failing to seed or to verify. |

## Rules the code keeps

1. **No dependencies.** `package.json` has no `dependencies` or `devDependencies`. Use Node built-ins
   (`node:crypto`, `node:http`, `node:test`), `/usr/bin/security` and the cached Touch ID helper on macOS,
   Windows Credential Manager (`advapi32.dll`) and Windows Hello on Windows, and `secret-tool` with PAM or the TTY on Linux.
2. **250 lines a file.** Split a module before it passes the cap.
3. **Policy comes from the ciphertext.** `schema.json` is a projection for reading. `resolveScope`, `vk run` and
   `/api/reveal` take `caller` and `tier` from the opened envelope, never from `schema.json`.
4. **No value in any output.** Imports, diffs, dossiers, audits, harvests, recovers, wallets and `/api/tree` print names,
   counts and fingerprints. A value leaves `vk` only into a child's environment (`vk run`), a request the egress
   proxy sends to a host on that key's egress list (`vk run --proxy`), a Cloudflare secret (`vk push-cf`) or one
   `POST /api/reveal`.
5. **Two recipients or more.** Never write an envelope sealed to fewer than `min_recipients` (2).
6. **Synthetic values only** in tests and fixtures. A test that needs a key uses `generateIdentity` and a store
   with `synthetic: true`.
7. **Human-only stays human-only.** `vk ui`, `vk recover` and `vk device init|add|remove` refuse to run under a
   detected agent on a store that is not synthetic; keep each refusal and its test.
8. **The Inspector's guards stay.** The exact `Host` check, the CSP, the `HttpOnly; SameSite=Strict` cookie and the
   `X-VK-CSRF` header are held by `test/ui-security.test.ts`.
9. **New files are TypeScript** (`.ts`), run by Node's type stripping.
10. **The egress proxy's guards stay.** The per-key host match, the `Host` and SNI check, the plain-HTTP refusal,
    the upstream trusted only against Node's bundled roots, the CA's name constraints, the phantom for every egress
    key when the caller is an agent, and the strict `--proxy` are each held by a test in `test/egress-proxy.test.ts`,
    `test/proxy-ca.test.ts` or `test/cli-run-proxy.test.ts`; removing one fails its test.

## Changing behaviour

Update the page that describes it in the same change: the overview for a flow or a rule, `envelope-and-scopes.md` for a
format, `threat-model.md` for a control and its test, and the command list in `README.md`. Bump `version` in
`package.json` (SemVer; it never goes backward).
