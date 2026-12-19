// Phantom tokens and egress allowlists for `vk run --proxy`: the rules a key's `egress` list makes, the stand-in a
// child holds in place of a value, and the swap the egress proxy makes inside a request to an allowed host.
// Owns: parsing and matching an allowlist entry, minting a phantom, swapping phantoms in a request's target and
// headers, and putting a phantom back where a response repeats a value. Does not own: the sockets (lib/egress-proxy.ts).
import { randomBytes } from "node:crypto";

export type HostRule = { host: string; wildcard: boolean; port: number };
export type Phantom = { name: string; token: string; value: string; rules: HostRule[] };
export type Swap = { target: string; rawHeaders: string[]; used: string[]; refused: string[] };

/** A phantom: `vkph_` and 256 random bits, base64url. It means something only to the proxy of the run that made it. */
const PHANTOM = /vkph_[A-Za-z0-9_-]{43}/g;
const LABEL = "[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?";
const HOSTNAME = new RegExp(`^(?=.{1,253}$)${LABEL}(?:\\.${LABEL})*$`);
const IPV4 = /^\d{1,3}(?:\.\d{1,3}){3}$/;
const BASIC = /^(Basic\s+)([A-Za-z0-9+/]+={0,2})\s*$/i;
const MIN_REDACT = 8;

export function mintPhantom(): string {
  return `vkph_${randomBytes(32).toString("base64url")}`;
}

/**
 * One allowlist entry: `api.example.com` (port 443), `api.example.com:8443`, `*.example.com` (any name below
 * example.com, never example.com itself) or `https://api.example.com`. An IP address, a path, a scheme other than
 * https and an entry with no dot (other than `localhost`) are refused: the proxy's CA may only name hosts.
 */
export function parseEgressRule(entry: string): HostRule {
  const bad = (why: string) => new Error(`invalid_egress_entry: "${entry}" (${why})`);
  let s = String(entry ?? "").trim().toLowerCase();
  const scheme = /^([a-z][a-z0-9+.-]*):\/\//.exec(s);
  if (scheme) {
    if (scheme[1] !== "https") throw bad("only https:// or a bare host name");
    s = s.slice(scheme[0].length).replace(/\/$/, "");
  }
  if (/[/?#@\s]/.test(s)) throw bad("a host name and an optional port, nothing else");
  let port = 443;
  const withPort = /^(.+):(\d{1,5})$/.exec(s);
  if (withPort) {
    s = withPort[1];
    port = Number(withPort[2]);
    if (port < 1 || port > 65535) throw bad("port out of range");
  }
  const wildcard = s.startsWith("*.");
  const host = (wildcard ? s.slice(2) : s).replace(/\.$/, "");
  if (IPV4.test(host) || !HOSTNAME.test(host)) throw bad("not a host name");
  if (!host.includes(".") && (wildcard || host !== "localhost")) throw bad("a bare label is not a host");
  return { host, wildcard, port };
}

export function parseEgress(entries: unknown): HostRule[] {
  return (Array.isArray(entries) ? entries : []).map((e) => parseEgressRule(String(e)));
}

export function normalizeHost(host: string): string {
  return String(host || "").toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
}

export function hostMatches(rule: HostRule, host: string, port: number): boolean {
  const h = normalizeHost(host);
  if (rule.port !== port) return false;
  return rule.wildcard ? h.endsWith(`.${rule.host}`) : h === rule.host;
}

export function hostAllowed(rules: HostRule[], host: string, port: number): boolean {
  return rules.some((r) => hostMatches(r, host, port));
}

function swapText(text: string, byToken: Map<string, Phantom>, host: string, port: number, used: Set<string>, refused: Set<string>, encode = (v: string) => v): string {
  return text.replace(PHANTOM, (token) => {
    const p = byToken.get(token);
    if (!p) return token;
    if (!hostAllowed(p.rules, host, port)) {
      refused.add(p.name);
      return token;
    }
    used.add(p.name);
    return encode(p.value);
  });
}

function swapHeader(name: string, value: string, byToken: Map<string, Phantom>, host: string, port: number, used: Set<string>, refused: Set<string>): string {
  const basic = name.toLowerCase() === "authorization" ? BASIC.exec(value) : null;
  if (basic) {
    const decoded = Buffer.from(basic[2], "base64").toString("utf8");
    const swapped = swapText(decoded, byToken, host, port, used, refused);
    if (swapped !== decoded) return `${basic[1]}${Buffer.from(swapped, "utf8").toString("base64")}`;
  }
  return swapText(value, byToken, host, port, used, refused);
}

/**
 * Swap every phantom in a request's target and headers for its value, when `host:port` is in that key's egress
 * list. A phantom whose list does not name the host is left in place and named in `refused`; the proxy then sends
 * nothing. A value in the target is percent-encoded; in `Authorization: Basic` it is swapped inside the credentials.
 */
export function swapRequest(req: { target: string; rawHeaders: string[] }, byToken: Map<string, Phantom>, host: string, port: number): Swap {
  const used = new Set<string>();
  const refused = new Set<string>();
  const target = swapText(req.target, byToken, host, port, used, refused, encodeURIComponent);
  const rawHeaders = [...req.rawHeaders];
  for (let i = 0; i + 1 < rawHeaders.length; i += 2) {
    rawHeaders[i + 1] = swapHeader(rawHeaders[i], rawHeaders[i + 1], byToken, host, port, used, refused);
  }
  return { target, rawHeaders, used: [...used], refused: [...refused] };
}

/** The names of every phantom of this run in a request, wherever it goes: for a request that is never swapped. */
export function phantomsIn(req: { target: string; rawHeaders: string[] }, byToken: Map<string, Phantom>): string[] {
  return swapRequest(req, byToken, "", 0).refused;
}

/** Put the phantom back wherever a response header repeats a value, so an echo never hands the child the value. */
export function redactValues(rawHeaders: string[], phantoms: Phantom[]): string[] {
  const out = [...rawHeaders];
  for (let i = 1; i < out.length; i += 2) {
    for (const p of phantoms) {
      if (p.value.length >= MIN_REDACT && out[i].includes(p.value)) out[i] = out[i].split(p.value).join(p.token);
    }
  }
  return out;
}

/** A value the proxy can put in a header: no CR, LF or NUL. Checked before the run starts, so a swap never fails. */
export function assertHeaderSafe(name: string, value: string): void {
  if (/[\r\n\0]/.test(value)) throw new Error(`proxy_value_unsafe: ${name} holds a line break or NUL and cannot be swapped into a request`);
}
