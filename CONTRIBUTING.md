# Contributing to `@drm3/vault`

Thanks for your interest in contributing to `@drm3/vault` (`vk`). Before opening a pull request, please read [`AGENTS.md`](AGENTS.md) and [`docs/architecture/overview.md`](docs/architecture/overview.md).

## Ground Rules

1. **Zero npm dependencies.** `package.json` must remain free of `dependencies` and `devDependencies`. Use Node.js `>= 24` built-ins and native OS primitives only.
2. **250-line file cap.** Every source and test file under `bin/`, `lib/`, `scripts/`, and `test/` must be `<= 250` lines (enforced by `npm run check:loc`). Split modules cleanly before they cross the cap.
3. **Policy comes from ciphertext.** Never trust plaintext `schema.json` for `caller` or `tier` enforcement.
4. **No secret values in output.** Commands, logs, diffs, audits, and `/api/tree` output names, counts, and fingerprints only.
5. **Synthetic values only in tests.** All test fixtures must use `SYNTH_*` placeholders and `synthetic: true` stores — never real credentials, emails, or home-directory paths.
6. **Keep docs in sync.** Update `README.md`, `docs/architecture/overview.md`, or `docs/architecture/threat-model.md` in the same PR when behavior changes. Every page under `docs/` must carry a `Status:` line in its first 15 lines.

## Running Checks Locally

```bash
npm run gate      # LOC cap, docs check, public-surface check, all tests, demo verify
npm run demo-ui   # Launch the Inspector UI over synthetic demo keys
```

All PRs must pass `npm run gate` across macOS, Linux, and Windows in CI.
