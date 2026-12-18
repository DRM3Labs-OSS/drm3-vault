#!/usr/bin/env node
// The docs check. docs/ holds architecture/ and product/ only, plus its README.md; every page carries a Status line in
// its first 15 lines; every relative link and image in the docs, README.md and AGENTS.md resolves to a file.
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = resolve(fileURLToPath(import.meta.url), "../..");
const DOCS = join(ROOT, "docs");
const FOLDERS = new Set(["architecture", "product"]);
const STATUS_RE = /Status:\s*(LIVE|PLANNED|GAP SPEC|GAP-SPEC|HISTORY)/i;
const LINK_RE = /!?\[[^\]]*\]\(([^)\s]+)(?:\s+"[^"]*")?\)/g;

const violations: string[] = [];
const pages: string[] = [];

function walk(dir: string): void {
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, e.name);
    if (e.isDirectory()) walk(p);
    else if (e.name.endsWith(".md")) pages.push(p);
  }
}

if (!existsSync(DOCS)) violations.push("docs/ folder missing");
else {
  for (const e of readdirSync(DOCS, { withFileTypes: true })) {
    if (e.isDirectory()) {
      if (!FOLDERS.has(e.name)) violations.push(`docs/${e.name}/ is neither architecture/ nor product/`);
      walk(join(DOCS, e.name));
    } else if (e.name !== "README.md") violations.push(`loose file at docs/ root: docs/${e.name}`);
  }
}

for (const p of pages) {
  const head = readFileSync(p, "utf8").split("\n").slice(0, 15).join("\n");
  if (!STATUS_RE.test(head)) violations.push(`no Status line in the first 15 lines: ${relative(ROOT, p)}`);
}

const linking = [join(DOCS, "README.md"), join(ROOT, "README.md"), join(ROOT, "AGENTS.md"), ...pages].filter((p) => existsSync(p));
let links = 0;
for (const p of linking) {
  const text = readFileSync(p, "utf8").replace(/```[\s\S]*?```/g, "").replace(/`[^`\n]*`/g, "");
  for (const m of text.matchAll(LINK_RE)) {
    const target = m[1];
    if (/^[a-z][a-z0-9+.-]*:/i.test(target) || target.startsWith("#")) continue;
    links++;
    const file = resolve(dirname(p), decodeURIComponent(target.split("#")[0]));
    if (!existsSync(file)) violations.push(`${relative(ROOT, p)} links to a missing file: ${target}`);
  }
}

if (violations.length) {
  for (const v of violations) console.error(`DOCS VIOLATION: ${v}`);
  process.exitCode = 1;
} else {
  console.log(`docs: ${pages.length} pages stamped, ${links} relative links resolve, 0 violations`);
}
