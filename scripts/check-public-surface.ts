#!/usr/bin/env node
// The public-surface check, run by the gate and before any release.
// 1. `npm pack --dry-run` would ship only package.json, README.md, LICENSE, bin/ and lib/.
// 2. No tracked file carries a home-folder path, an email address outside the example domains, or a string that looks
//    like a live credential.
// 3. With `--terms <file>` (or $VK_SURFACE_TERMS): no tracked file carries a term or pattern from that file, and
//    AGENTS.md none of its `agents_patterns`. The file is JSON, `{ "terms": [], "patterns": [], "agents_patterns": [] }`;
//    terms match case-blind, patterns are case-blind regular expressions. It is kept outside the repository, because
//    it lists what must not appear in it. `--release` fails when no terms file is given, so a release cannot skip it.
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = resolve(fileURLToPath(import.meta.url), "../..");
const SELF = "scripts/check-public-surface.ts";
const ALLOWED_PACK = /^(package\.json|README\.md|LICENSE|(bin|lib)\/.+)$/;
const EXAMPLE_MAIL = /@([a-z0-9-]+\.)*(example(\.(com|org|net))?|test|invalid|localhost)$/i;
const CREDENTIALS: Array<[string, RegExp]> = [
  ["a GitHub token", /\bgh[pousr]_[A-Za-z0-9]{36,}/],
  ["an AWS access key", /\bAKIA[0-9A-Z]{16}\b/],
  ["a Stripe live key", /\b[rs]k_live_[A-Za-z0-9]{16,}/],
  ["an API secret key", /\bsk-[A-Za-z0-9_-]{32,}/],
  ["a Slack token", /\bxox[abprs]-[A-Za-z0-9-]{20,}/],
  ["a Google API key", /\bAIza[0-9A-Za-z_-]{35}\b/],
  ["a PEM private key", /-----BEGIN [A-Z ]*PRIVATE KEY-----/],
  ["a vault secret identity", /\bvksec1_[A-Za-z0-9_-]{40,}/],
  ["a 32-byte hex private key", /\b0x[0-9a-fA-F]{64}\b/],
];

const args = process.argv.slice(2);
const argAt = (flag: string) => (args.includes(flag) ? args[args.indexOf(flag) + 1] : undefined);
const release = args.includes("--release");
const termsPath = argAt("--terms") || process.env.VK_SURFACE_TERMS || "";
const hits: string[] = [];

let terms: string[] = [];
let patterns: RegExp[] = [];
let agentsPatterns: RegExp[] = [];
if (termsPath) {
  if (!existsSync(termsPath)) throw new Error(`terms_file_missing: ${termsPath}`);
  const t = JSON.parse(readFileSync(termsPath, "utf8"));
  terms = (t.terms || []).map((s: string) => String(s).toLowerCase());
  patterns = (t.patterns || []).map((s: string) => new RegExp(s, "i"));
  agentsPatterns = (t.agents_patterns || []).map((s: string) => new RegExp(s, "i"));
} else if (release) {
  hits.push("--release needs --terms <file> or $VK_SURFACE_TERMS: a release is never checked without the terms list");
}

const git = (a: string[]) => execFileSync("git", a, { cwd: ROOT, encoding: "utf8" });
const files = git(["ls-files", "-co", "--exclude-standard"]).split("\n").filter((f) => f && f !== SELF && existsSync(join(ROOT, f)));

for (const rel of files) {
  const raw = readFileSync(join(ROOT, rel));
  if (raw.includes(0)) continue;
  const text = raw.toString("utf8");
  const lower = text.toLowerCase();
  for (const term of terms) if (lower.includes(term)) hits.push(`${rel}: a listed term (${term.length} characters, starts "${term.slice(0, 2)}")`);
  for (const re of patterns) if (re.test(text)) hits.push(`${rel}: a listed pattern (${re.source.slice(0, 12)}...)`);
  if (rel === "AGENTS.md") for (const re of agentsPatterns) if (re.test(text)) hits.push(`${rel}: an AGENTS.md pattern (${re.source.slice(0, 12)}...)`);
  if (/(^|[^$\w])\/(Users|home)\/[A-Za-z]/.test(text)) hits.push(`${rel}: a home-folder path`);
  for (const m of text.matchAll(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g)) {
    if (!EXAMPLE_MAIL.test(m[0])) hits.push(`${rel}: an email address outside the example domains`);
  }
  for (const [what, re] of CREDENTIALS) if (re.test(text)) hits.push(`${rel}: ${what}`);
}

const npmBin = process.platform === "win32" ? "npm.cmd" : "npm";
const pack = JSON.parse(execFileSync(npmBin, ["pack", "--dry-run", "--json"], { cwd: ROOT, encoding: "utf8", shell: process.platform === "win32", stdio: ["ignore", "pipe", "pipe"] }));
const packed: Array<{ path: string }> = pack[0]?.files || [];
for (const f of packed) if (!ALLOWED_PACK.test(f.path)) hits.push(`npm pack would ship ${f.path}`);

if (hits.length) {
  for (const h of hits) console.error(`PUBLIC SURFACE VIOLATION: ${h}`);
  process.exitCode = 1;
} else {
  const how = termsPath ? `${terms.length} terms and ${patterns.length + agentsPatterns.length} patterns` : "no terms list (pass --terms for a release)";
  console.log(`public-surface: clean across ${files.length} files, ${packed.length} packed; ${how}`);
}
