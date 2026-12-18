#!/usr/bin/env node
// Export the committed tree as a new repository with one root commit and no history, for a first public release or a
// public mirror. It never pushes and never adds a remote.
//
//   node scripts/export-clean.ts <new folder> --terms <file> [--message <text>]
//
// 1. Refuses uncommitted changes to tracked files: what is exported is HEAD, so HEAD is what gets checked.
// 2. Writes `git archive HEAD` into the new folder (it must not exist or be empty), then `git init` and `git add -A`.
// 3. Runs, inside the new folder, the public-surface check with `--release` and the terms file, then the whole gate.
// 4. Makes the one commit and prints its id and the commands that would publish it.
import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, readdirSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = resolve(fileURLToPath(import.meta.url), "../..");
const args = process.argv.slice(2);
const argAt = (flag: string) => (args.includes(flag) ? args[args.indexOf(flag) + 1] : undefined);
const dest = args[0] && !args[0].startsWith("--") ? resolve(args[0]) : "";
const terms = argAt("--terms") || process.env.VK_SURFACE_TERMS || "";
const message = argAt("--message") || "Initial public release";

function fail(msg: string): never {
  console.error(`export-clean: ${msg}`);
  process.exit(1);
}

function run(cmd: string, a: string[], cwd: string, env: NodeJS.ProcessEnv = process.env): void {
  const r = spawnSync(cmd, a, { cwd, stdio: "inherit", env });
  if (r.status !== 0) fail(`${cmd} ${a.join(" ")} exited ${r.status ?? r.signal}; the new folder is left for inspection`);
}

if (!dest) fail("usage: node scripts/export-clean.ts <new folder> --terms <file> [--message <text>]");
if (!terms || !existsSync(resolve(terms))) fail("--terms <file> is required and must exist: a release is never checked without it");
if (existsSync(dest) && readdirSync(dest).length) fail(`${dest} is not empty`);
const dirty = execFileSync("git", ["status", "--porcelain", "--untracked-files=no"], { cwd: ROOT, encoding: "utf8" }).trim();
if (dirty) fail("tracked files have uncommitted changes; commit or stash them first");

const head = execFileSync("git", ["rev-parse", "HEAD"], { cwd: ROOT, encoding: "utf8" }).trim();
mkdirSync(dest, { recursive: true });
const archive = execFileSync("git", ["archive", "--format=tar", "HEAD"], { cwd: ROOT, maxBuffer: 256 * 1024 * 1024 });
const untar = spawnSync("tar", ["-x", "-C", dest], { input: archive });
if (untar.status !== 0) fail("tar could not unpack the archive");

run("git", ["init", "-q", "-b", "main"], dest);
run("git", ["add", "-A"], dest);
const env = { ...process.env, VK_SURFACE_TERMS: resolve(terms) };
run("node", ["scripts/check-public-surface.ts", "--release", "--terms", resolve(terms)], dest, env);
run("npm", ["run", "-s", "gate"], dest, env);
run("git", ["commit", "-q", "-m", message], dest);

const root = execFileSync("git", ["rev-parse", "HEAD"], { cwd: dest, encoding: "utf8" }).trim();
console.log(`export-clean: ${dest} holds one commit ${root.slice(0, 12)} with the tree of ${head.slice(0, 12)}, and no history`);
console.log("export-clean: nothing was pushed. To publish it:");
console.log(`  git -C ${dest} remote add origin <the public repository's address>`);
console.log(`  git -C ${dest} push -u origin main`);
