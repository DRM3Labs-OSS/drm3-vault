#!/usr/bin/env node
// Generates a deterministic synthetic demo store (`fixtures/demo-store`) with zero real secrets.
import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { generateIdentity, valueFingerprint } from "../lib/crypto.ts";
import { verifyStore } from "../lib/resolve.ts";
import { normalizeKeyEntry, writeSchemaProjection, writeScopeEnv, writeScopeMeta, writeVaultMeta } from "../lib/store.ts";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const STORE = join(ROOT, "fixtures", "demo-store");
const verifyOnly = process.argv.includes("--verify");

export function seedDemoStore(storeDir = STORE) {
  rmSync(storeDir, { recursive: true, force: true });
  const owner = generateIdentity("owner");
  const recovery = generateIdentity("recovery");
  const contractor = generateIdentity("contractor-workers");

  writeVaultMeta(storeDir, {
    format: "drm3-vault-store/v1",
    synthetic: true,
    min_recipients: 2,
    envs: ["prod", "local"],
    recipients: [
      { id: owner.id, label: "Owner (Touch ID)", role: "owner", pub: owner.pub, rules: [{ prefix: "*", envs: ["*"] }] },
      { id: recovery.id, label: "Offline Recovery", role: "recovery", pub: recovery.pub, rules: [{ prefix: "*", envs: ["*"] }] },
      { id: contractor.id, label: "Workers Contractor", role: "contractor", pub: contractor.pub, rules: [{ prefix: "platform/workers", envs: ["local"] }] },
    ],
  });

  const keysDir = join(storeDir, ".keys");
  mkdirSync(keysDir, { recursive: true });
  for (const [f, id] of [["owner.key", owner], ["recovery.key", recovery], ["contractor.key", contractor]]) {
    writeFileSync(join(keysDir, f), JSON.stringify(id, null, 2) + "\n", { mode: 0o600 });
  }

  const soonIso = new Date(Date.now() + 7 * 86_400_000).toISOString().slice(0, 10);
  const k = (val, extra) => normalizeKeyEntry({ value: val, ...extra });

  writeScopeMeta(storeDir, "platform", "Acme platform root (shared across app & workers)");
  writeScopeEnv(storeDir, "platform", "prod", {
    scope_note: "Root platform prod boundary. Isolated client scopes must NEVER inherit from here.",
    keys: {
      CLOUDFLARE_API_KEY: k("SYNTH_CF_GLOBAL_KEY_0001", {
        desc: "Global Cloudflare account key (Registrar + billing).",
        shape: "^SYNTH_CF_GLOBAL_",
        caller: "human",
        tier: "spend",
        egress: ["api.cloudflare.com"],
        owner: "Acme Cloud Account (ops@acme.example)",
        origin_source: "Synthesized demo seed (platform root)",
        note: "Never serve to agents; human Touch ID only.",
        issuer: "CF Dashboard -> My Profile -> API Tokens",
      }),
      CLOUDFLARE_API_TOKEN: k("SYNTH_CF_DEPLOY_TOKEN_PLATFORM", {
        desc: "Scoped Cloudflare Workers/D1/R2 deploy token.",
        shape: "^SYNTH_CF_DEPLOY_",
        caller: "agent-ok",
        tier: "deploy",
        egress: ["api.cloudflare.com"],
        note: "Shared deploy token; expires soon to demo expiry radar.",
        issuer: "CF Dashboard -> Account API Tokens",
        expires_at: soonIso,
      }),
    },
  });
  writeScopeEnv(storeDir, "platform", "local", {
    scope_note: "Local platform root defaults (non-prod).",
    keys: {
      CLOUDFLARE_API_TOKEN: k("SYNTH_CF_LOCAL_DEV_TOKEN", {
        desc: "Scoped Cloudflare Workers/D1/R2 deploy token.",
        caller: "agent-ok",
        tier: "deploy",
        egress: ["api.cloudflare.com"],
      }),
    },
  });

  writeScopeMeta(storeDir, "platform/app", "Core web & API services");
  writeScopeMeta(storeDir, "platform/app/billing", "Billing & payouts service");
  writeScopeEnv(storeDir, "platform/app/billing", "prod", {
    scope_note: "Checkout & payouts; Stripe live keys stay human-only.",
    keys: {
      STRIPE_SECRET_KEY: k("SYNTH_STRIPE_LIVE_KEY_0001", {
        desc: "Stripe live secret key for checkout & payouts.",
        shape: "^SYNTH_STRIPE_",
        caller: "human",
        tier: "spend",
        egress: ["api.stripe.com"],
        owner: "Acme Inc. Stripe Live",
        origin_source: "Synthesized demo seed (billing prod)",
        note: "Human biometric gate required for any command touching Stripe.",
        issuer: "Stripe Dashboard -> Developers -> API keys",
      }),
      BILLING_READ_KEY: k("SYNTH_BILLING_READ_0001", {
        desc: "Read-only key for billing diagnostics.",
        caller: "agent-ok",
        tier: "read",
        egress: ["billing.acme.example"],
      }),
    },
  });

  writeScopeMeta(storeDir, "platform/app/releases", "Release artifact signing (leaf scope only)");
  writeScopeEnv(storeDir, "platform/app/releases", "prod", {
    scope_note: "Isolated leaf scope for release signing; never inherited by other services.",
    keys: {
      RELEASE_SIGNING_KEY: k("SYNTH_RELEASE_SIGN_KEY_0001", {
        desc: "Ed25519 release signing key scoped to artifact publishing only.",
        caller: "human",
        tier: "root-crypto",
        owner: "Release Engineering (rel@acme.example)",
        note: "Leaf-scoped human-only signing key; never shared across services.",
        issuer: "Hardware security module",
      }),
    },
  });

  writeScopeMeta(storeDir, "platform/workers", "Background worker services");
  writeScopeEnv(storeDir, "platform/workers", "prod", {
    scope_note: "Shared internal queue auth for background workers.",
    keys: {
      QUEUE_CALLER_TOKEN: k("SYNTH_QUEUE_CALLER_PROD", {
        desc: "Shared auth token for worker-to-worker queue dispatch.",
        caller: "agent-ok",
        tier: "write",
        egress: ["queue.acme.example"],
        pushed: {
          "cf:mailer-worker": { hmac: valueFingerprint("QUEUE_CALLER_TOKEN", "SYNTH_QUEUE_CALLER_PROD"), at: "2026-12-08T18:00:00Z" },
        },
      }),
    },
  });
  writeScopeEnv(storeDir, "platform/workers", "local", {
    scope_note: "Local workers subtree shared with contractors.",
    keys: {
      QUEUE_CALLER_TOKEN: k("SYNTH_QUEUE_CALLER_LOCAL_DEV", {
        desc: "Shared auth token for local worker dev.",
        caller: "agent-ok",
        tier: "write",
        note: "Safe synthetic local test key for contractors.",
      }),
    },
  });

  writeScopeMeta(storeDir, "platform/workers/mailer", "Transactional email worker");
  writeScopeEnv(storeDir, "platform/workers/mailer", "prod", {
    scope_note: "Dedicated deploy token & SMTP key for transactional mail.",
    keys: {
      CLOUDFLARE_API_TOKEN: k("SYNTH_CF_DEPLOY_MAILER_DEDICATED", {
        caller: "agent-ok",
        tier: "deploy",
        egress: ["api.cloudflare.com"],
        override_note: "Dedicated token isolated for mailer-worker deploys.",
      }),
      SMTP_API_KEY: k("SYNTH_SMTP_KEY_MAILER_001", {
        desc: "Transactional email API key (drifted to demo drift detection).",
        caller: "agent-ok",
        tier: "write",
        egress: ["smtp.acme.example"],
        note: "Pushed hash intentionally drifted to demo drift detection.",
        pushed: {
          "cf:mailer-worker": { hmac: "deadbeef00001111", at: "2026-12-07T20:00:00Z" },
        },
      }),
    },
  });

  writeScopeMeta(storeDir, "platform/workers/weather", "Public weather data fetcher");
  writeScopeEnv(storeDir, "platform/workers/weather", "local", {
    keys: {
      WEATHER_API_KEY: k("SYNTH_WEATHER_LOCAL_KEY", {
        desc: "Weather API key for local fetcher tests.",
        caller: "agent-ok",
        tier: "read",
        egress: ["api.weather.example"],
      }),
    },
  });
  writeScopeEnv(storeDir, "platform/workers/weather", "prod", {
    keys: {
      WEATHER_API_KEY: k("SYNTH_WEATHER_PROD_KEY", {
        desc: "Weather API key for scheduled hourly fetches.",
        caller: "agent-ok",
        tier: "read",
        egress: ["api.weather.example"],
      }),
    },
  });

  writeScopeMeta(storeDir, "tenant", "Isolated tenant trust domain (never inherits platform)");
  writeScopeMeta(storeDir, "tenant/client-a", "Client-A dedicated tenant rail");
  writeScopeEnv(storeDir, "tenant/client-a", "prod", {
    scope_note: "Separate Cloudflare & cloud project per client contract.",
    keys: {
      CLIENT_CF_API_TOKEN: k("SYNTH_CLIENT_CF_TOKEN_0001", {
        desc: "Client-A Cloudflare Workers/D1 token (isolated from platform).",
        caller: "human",
        tier: "deploy",
        egress: ["api.cloudflare.com"],
        note: "Client boundary — never merge into platform.",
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
