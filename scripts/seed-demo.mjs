#!/usr/bin/env node
// Generates a deterministic synthetic demo store (`fixtures/demo-store`) with zero real secrets.
import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { generateIdentity, valueFingerprint } from "../lib/crypto.ts";
import { verifyStore } from "../lib/resolve.mjs";
import { normalizeKeyEntry, writeSchemaProjection, writeScopeEnv, writeScopeMeta, writeVaultMeta } from "../lib/store.mjs";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const STORE = join(ROOT, "fixtures", "demo-store");
const verifyOnly = process.argv.includes("--verify");

export function seedDemoStore(storeDir = STORE) {
  rmSync(storeDir, { recursive: true, force: true });
  const owner = generateIdentity("owner");
  const recovery = generateIdentity("recovery");
  const contractor = generateIdentity("contractor-ingest");

  writeVaultMeta(storeDir, {
    format: "drm3-vault-store/v1",
    synthetic: true,
    min_recipients: 2,
    envs: ["prod", "local"],
    recipients: [
      { id: owner.id, label: "Owner (Touch ID)", role: "owner", pub: owner.pub, rules: [{ prefix: "*", envs: ["*"] }] },
      { id: recovery.id, label: "Offline Recovery", role: "recovery", pub: recovery.pub, rules: [{ prefix: "*", envs: ["*"] }] },
      { id: contractor.id, label: "Ingest Contractor", role: "contractor", pub: contractor.pub, rules: [{ prefix: "commons/ingest", envs: ["local"] }] },
    ],
  });

  const keysDir = join(storeDir, ".keys");
  mkdirSync(keysDir, { recursive: true });
  for (const [f, id] of [["owner.key", owner], ["recovery.key", recovery], ["contractor.key", contractor]]) {
    writeFileSync(join(keysDir, f), JSON.stringify(id, null, 2) + "\n", { mode: 0o600 });
  }

  const soonIso = new Date(Date.now() + 7 * 86_400_000).toISOString().slice(0, 10);
  const k = (val, extra) => normalizeKeyEntry({ value: val, ...extra });

  writeScopeMeta(storeDir, "commons", "Platform commons root (shared across core, ingest, ops)");
  writeScopeEnv(storeDir, "commons", "prod", {
    scope_note: "Root commons prod boundary. Enterprise/partner scopes must NEVER inherit from here.",
    keys: {
      CLOUDFLARE_API_KEY: k("SYNTH_CF_GLOBAL_KEY_0001", {
        desc: "Global Cloudflare account key (Registrar + billing).",
        shape: "^SYNTH_CF_GLOBAL_",
        caller: "human",
        tier: "spend",
        egress: ["api.cloudflare.com"],
        owner: "Acme Cloud Account (ops@acme.example)",
        origin_source: "Synthesized demo seed (commons root)",
        note: "Never serve to agents; human Touch ID only.",
        issuer: "CF Dashboard -> My Profile -> API Tokens",
      }),
      CLOUDFLARE_API_TOKEN: k("SYNTH_CF_DEPLOY_TOKEN_COMMONS", {
        desc: "Scoped Cloudflare Workers/D1/R2 deploy token.",
        shape: "^SYNTH_CF_DEPLOY_",
        caller: "agent-ok",
        tier: "deploy",
        egress: ["api.cloudflare.com"],
        note: "Shared deploy token; expires soon to demo expiry radar.",
        issuer: "CF Dashboard -> Account API Tokens",
        expires_at: soonIso,
      }),
      PROVENANCE_SIGNING_MNEMONIC: k("SYNTH_MNEMONIC_COMMONS_ROOT", {
        desc: "BIP39 root signing seed for artifact signatures.",
        caller: "human",
        tier: "root-crypto",
        note: "Human ceremony key only.",
        issuer: "Offline ceremony ledger",
      }),
    },
  });
  writeScopeEnv(storeDir, "commons", "local", {
    scope_note: "Local commons root defaults (non-prod).",
    keys: {
      CLOUDFLARE_API_TOKEN: k("SYNTH_CF_LOCAL_DEV_TOKEN", {
        desc: "Scoped Cloudflare Workers/D1/R2 deploy token.",
        caller: "agent-ok",
        tier: "deploy",
        egress: ["api.cloudflare.com"],
      }),
    },
  });

  writeScopeMeta(storeDir, "commons/core", "Core platform services (auth, billing, warehouse)");
  writeScopeMeta(storeDir, "commons/core/billing", "Billing & payouts service");
  writeScopeEnv(storeDir, "commons/core/billing", "prod", {
    scope_note: "Money engine; Stripe payouts live here.",
    keys: {
      STRIPE_SECRET_KEY: k("SYNTH_STRIPE_LIVE_KEY_0001", {
        desc: "Stripe live secret key for checkout & payouts.",
        shape: "^SYNTH_STRIPE_",
        caller: "human",
        tier: "spend",
        egress: ["api.stripe.com"],
        owner: "Acme Inc. Stripe Live",
        origin_source: "Synthesized demo seed (billing prod)",
        note: "Human Touch ID required for any command touching Stripe.",
        issuer: "Stripe Dashboard -> Developers -> API keys",
      }),
      BILLING_OPERATOR_KEY: k("SYNTH_BILLING_OP_0001", {
        desc: "Internal operator key for billing diagnostics.",
        caller: "agent-ok",
        tier: "read",
        egress: ["billing.acme.example"],
      }),
    },
  });

  writeScopeMeta(storeDir, "commons/ingest", "Ingest & feed processing services");
  writeScopeEnv(storeDir, "commons/ingest", "prod", {
    scope_note: "Service binding caller key shared across ingest workers.",
    keys: {
      ENGINE_CALLER_KEY: k("SYNTH_ENGINE_CALLER_PROD", {
        desc: "Shared X-Engine-Key for worker-to-worker feed ingestion.",
        caller: "agent-ok",
        tier: "write",
        egress: ["feeds.acme.example"],
        pushed: {
          "cf:rss-ingest": { hmac: valueFingerprint("ENGINE_CALLER_KEY", "SYNTH_ENGINE_CALLER_PROD"), at: "2026-12-08T18:00:00Z" },
        },
      }),
    },
  });
  writeScopeEnv(storeDir, "commons/ingest", "local", {
    scope_note: "Local ingest subtree shared with ingest contractors.",
    keys: {
      ENGINE_CALLER_KEY: k("SYNTH_ENGINE_CALLER_LOCAL_DEV", {
        desc: "Shared X-Engine-Key for local wrangler dev.",
        caller: "agent-ok",
        tier: "write",
        note: "Safe synthetic local test key for contractors.",
      }),
    },
  });

  writeScopeMeta(storeDir, "commons/ingest/rss-ingest", "Feed ingest worker");
  writeScopeEnv(storeDir, "commons/ingest/rss-ingest", "prod", {
    scope_note: "Isolated deploy token for feed ingest cutover.",
    keys: {
      CLOUDFLARE_API_TOKEN: k("SYNTH_CF_DEPLOY_RSS_DEDICATED", {
        caller: "agent-ok",
        tier: "deploy",
        egress: ["api.cloudflare.com"],
        override_note: "Dedicated token isolated for rss-ingest deploys; drop override after token audit.",
      }),
      WAREHOUSE_INGEST_KEY: k("SYNTH_KEY_INGEST_RSS_3000RPM", {
        desc: "Analytics append key for raw_feeds.* tables (3,000 rpm).",
        caller: "agent-ok",
        tier: "write",
        egress: ["warehouse.acme.example"],
        note: "Must stay >= 3,000 rpm; pushed hash intentionally drifted to demo drift detection.",
        pushed: {
          "cf:rss-ingest": { hmac: "deadbeef00001111", at: "2026-12-07T20:00:00Z" },
        },
      }),
    },
  });

  writeScopeMeta(storeDir, "commons/ingest/census", "Public census data collector");
  writeScopeEnv(storeDir, "commons/ingest/census", "local", {
    keys: {
      CENSUS_API_KEY: k("SYNTH_CENSUS_LOCAL_KEY", {
        desc: "Census API key for local fetcher verification.",
        caller: "agent-ok",
        tier: "read",
        egress: ["api.census.gov"],
        note: "Canary key for Rung 1/2 local testing.",
      }),
    },
  });
  writeScopeEnv(storeDir, "commons/ingest/census", "prod", {
    keys: {
      CENSUS_API_KEY: k("SYNTH_CENSUS_PROD_KEY", {
        desc: "Census API key for production hourly/daily fetches.",
        caller: "agent-ok",
        tier: "read",
        egress: ["api.census.gov"],
      }),
    },
  });

  writeScopeMeta(storeDir, "enterprise", "Isolated enterprise trust domain (never inherits commons)");
  writeScopeMeta(storeDir, "enterprise/partner-a", "Partner-A isolated tenant rail");
  writeScopeEnv(storeDir, "enterprise/partner-a", "prod", {
    scope_note: "Separate Cloudflare & cloud project per partner contract.",
    keys: {
      PARTNER_CF_API_TOKEN: k("SYNTH_PARTNER_CF_TOKEN_0001", {
        desc: "Partner-A Cloudflare Workers/D1 token (isolated from commons).",
        caller: "human",
        tier: "deploy",
        egress: ["api.cloudflare.com"],
        note: "Partner agreement boundary — never merge into commons.",
      }),
    },
  });

  writeSchemaProjection(storeDir, owner);
  return { storeDir, owner, recovery, contractor };
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const seeded = seedDemoStore(STORE);
  if (verifyOnly) {
    const res = verifyStore(seeded.storeDir, seeded.owner);
    console.log(JSON.stringify(res, null, 2));
    if (!res.ok) process.exit(1);
  } else {
    console.log(`Seeded synthetic demo store at ${seeded.storeDir}`);
  }
}
