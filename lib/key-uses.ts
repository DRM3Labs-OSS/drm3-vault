// When each key was last served: one line per serve in a local log, key names only, never a value.
// `vk run` and any door that hands vault keys to a command write it; the key page and `vk audit` read it.
// Owns: the log's path, writing a serve, reading the last serve of each key. Does not own: the vault's records.
import { appendFileSync, closeSync, existsSync, mkdirSync, openSync, readSync, statSync } from "node:fs";
import { homedir } from "node:os";
import { basename, dirname, join } from "node:path";

export type Serve = { at: string; keys: string[]; scope: string; program: string; where: string; caller: string; via?: "proxy" };
export type LastServe = { at: string; scope: string; program: string; where: string; caller: string; count30d: number };

const NAME = /^[A-Za-z_][A-Za-z0-9_]*$/;
const MAX_READ = 4 * 1024 * 1024;
const DAY = 86_400_000;

export function usesPath(platform = process.platform, env = process.env): string {
  if (env.VK_USES_LOG) return env.VK_USES_LOG;
  if (platform === "win32" && env.LOCALAPPDATA) {
    return join(env.LOCALAPPDATA, "drm3-vault", "uses.jsonl");
  }
  return join(homedir(), ".local", "state", "drm3-vault", "uses.jsonl");
}

/** Append one serve. Never throws: a log that cannot be written never stops the command it describes. */
export function recordServe(
  s: { keys: string[]; scope?: string; program?: string; where?: string; caller?: string; via?: "proxy" },
  path = usesPath(),
): void {
  try {
    const keys = (s.keys || []).filter((k) => NAME.test(k));
    if (!keys.length) return;
    mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
    const line: Serve = {
      at: new Date().toISOString(),
      keys,
      scope: s.scope || "",
      program: basename(String(s.program || "")),
      where: s.where || "",
      caller: s.caller || "",
      ...(s.via ? { via: s.via } : {}),
    };
    appendFileSync(path, `${JSON.stringify(line)}\n`, { mode: 0o600 });
  } catch {
    // the serve goes on without its line
  }
}

/** The newest serves, from the tail of the log (its last 4 MB), oldest first. */
export function readServes(path = usesPath()): Serve[] {
  if (!existsSync(path)) return [];
  const size = statSync(path).size;
  const start = Math.max(0, size - MAX_READ);
  const buf = Buffer.alloc(size - start);
  const fd = openSync(path, "r");
  try {
    readSync(fd, buf, 0, buf.length, start);
  } finally {
    closeSync(fd);
  }
  const lines = buf.toString("utf8").split("\n");
  if (start > 0) lines.shift();
  const out: Serve[] = [];
  for (const l of lines) {
    try {
      const s = JSON.parse(l);
      if (s && Array.isArray(s.keys) && typeof s.at === "string") out.push(s);
    } catch {
      // a torn line is skipped
    }
  }
  return out;
}

/** A serve names the scope each key was defined in (an inherited key, its ancestor), so a match is exact. */
export function servedFrom(serveScope: string, definedIn: string): boolean {
  return serveScope !== "" && serveScope === definedIn;
}

/** Record one serve per defining scope: `from` maps each served key name to the scope that defines it. */
export function recordServes(from: Map<string, string>, s: { program?: string; where?: string; caller?: string; via?: "proxy" }, path = usesPath()): void {
  const groups = new Map<string, string[]>();
  for (const [name, scope] of from) groups.set(scope, [...(groups.get(scope) || []), name]);
  for (const [scope, keys] of groups) recordServe({ ...s, keys, scope }, path);
}

/** The last serve of one key, defined in one scope, and how many serves it had in the last 30 days. */
export function lastServe(serves: Serve[], name: string, definedIn: string, now = Date.now()): LastServe | null {
  let last: Serve | null = null;
  let count30d = 0;
  for (const s of serves) {
    if (!s.keys.includes(name) || !servedFrom(s.scope, definedIn)) continue;
    last = s;
    if (now - Date.parse(s.at) < 30 * DAY) count30d += 1;
  }
  if (!last) return null;
  return { at: last.at, scope: last.scope, program: last.program, where: last.where, caller: last.caller, count30d };
}
