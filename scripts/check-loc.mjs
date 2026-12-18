#!/usr/bin/env node
// 250-line ratchet for drm3-vault source files (zero ledger entries allowed).
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const CAP = 250;
const ROOT = resolve(fileURLToPath(import.meta.url), "../..");
const ROOTS = ["bin", "lib", "scripts", "test"];
const EXT = /\.(mjs|js|ts)$/;

function* walk(dir) {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) yield* walk(p);
    else if (EXT.test(name)) yield p;
  }
}

let failures = 0;
let files = 0;
for (const r of ROOTS) {
  for (const f of walk(join(ROOT, r))) {
    files++;
    const lines = (readFileSync(f, "utf8").match(/\n/g) || []).length;
    if (lines > CAP) {
      console.error(`LOC ratchet: ${f} is ${lines} lines (cap ${CAP})`);
      failures++;
    }
  }
}

if (failures) process.exit(1);
console.log(`LOC ratchet: ${files} files checked, every file <= ${CAP} lines`);
