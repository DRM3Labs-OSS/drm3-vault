// The egress proxy of `vk run --proxy`: a forward proxy on 127.0.0.1 for one run. A CONNECT to a host in a key's
// egress list is opened with a leaf from the run's CA (lib/proxy-ca.ts) and each request in it is swapped
// (lib/egress.ts) and sent on over TLS verified against Node's bundled roots. A CONNECT to any other host is a blind
// tunnel; a plain-HTTP request that carries a phantom is refused. Owns: the sockets, the refusals and the forwarding.
import { createServer, request as httpRequest, type IncomingMessage, type ServerResponse } from "node:http";
import { Agent as HttpsAgent, request as httpsRequest } from "node:https";
import { connect as netConnect, type AddressInfo, type Socket } from "node:net";
import { createSecureContext, rootCertificates, TLSSocket } from "node:tls";
import { hostAllowed, hostMatches, normalizeHost, phantomsIn, redactValues, swapRequest, type Phantom } from "./egress.ts";
import { createProxyCa } from "./proxy-ca.ts";

export type ProxyEvent = { kind: "swapped" | "refused"; host: string; port: number; keys: string[]; reason: string };
export type ProxyOptions = {
  phantoms: Phantom[];
  /** Trust anchors for the upstream, in place of Node's bundled roots. For tests; the CLI never sets it. */
  upstreamCa?: string[];
  onEvent?: (e: ProxyEvent) => void;
};
export type EgressProxy = { url: string; port: number; caPem: string; stats: { swapped: number; refused: number }; close(): Promise<void> };
type Target = { host: string; port: number };

const HOP = new Set(["connection", "keep-alive", "proxy-connection", "proxy-authorization", "proxy-authenticate", "te", "trailer", "transfer-encoding", "upgrade"]);

export function parseAuthority(authority: string | undefined, defaultPort: number): Target | null {
  const m = /^(\[[0-9a-fA-F:.]+\]|[^:[\]\s/]+)(?::(\d{1,5}))?$/.exec(String(authority || ""));
  if (!m) return null;
  const port = m[2] ? Number(m[2]) : defaultPort;
  if (!(port >= 1 && port <= 65535)) return null;
  return { host: normalizeHost(m[1]), port };
}

function dropHopHeaders(raw: string[]): string[] {
  const out: string[] = [];
  for (let i = 0; i + 1 < raw.length; i += 2) if (!HOP.has(raw[i].toLowerCase())) out.push(raw[i], raw[i + 1]);
  return out;
}

function answer(res: ServerResponse, status: number, text: string): void {
  if (res.headersSent) return void res.destroy();
  res.writeHead(status, { "content-type": "text/plain; charset=utf-8", "x-vk-proxy": status === 502 ? "upstream-failed" : "refused", connection: "close" });
  res.end(`vk-proxy: ${text}\n`);
}

const rawAnswer = (sock: Socket, status: string) => sock.end(`HTTP/1.1 ${status}\r\nX-VK-Proxy: refused\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`);

export async function startEgressProxy(opts: ProxyOptions): Promise<EgressProxy> {
  const { phantoms } = opts;
  const byToken = new Map(phantoms.map((p) => [p.token, p]));
  const byName = new Map(phantoms.map((p) => [p.name, p]));
  const rules = phantoms.flatMap((p) => p.rules);
  const ca = createProxyCa(rules);
  const stats = { swapped: 0, refused: 0 };
  const sockets = new Set<Socket>();
  const targets = new WeakMap<object, Target>();
  const agent = new HttpsAgent({ keepAlive: true, ca: opts.upstreamCa ?? [...rootCertificates] });
  const track = (s: Socket) => {
    sockets.add(s);
    s.once("close", () => sockets.delete(s));
  };
  const emit = (kind: ProxyEvent["kind"], t: Target, keys: string[], reason: string) => {
    stats[kind] += 1;
    opts.onEvent?.({ kind, host: t.host, port: t.port, keys, reason });
  };

  // A request inside an opened CONNECT: same host as the tunnel, phantoms swapped only for their own lists.
  const inner = createServer((req: IncomingMessage, res: ServerResponse) => {
    const t = targets.get(req.socket);
    if (!t) return answer(res, 500, "no tunnel for this request");
    const sni = (req.socket as TLSSocket).servername;
    const named = req.headers.host ? parseAuthority(req.headers.host, 443) : t;
    if ((sni && normalizeHost(sni) !== t.host) || !named || named.host !== t.host || named.port !== t.port) {
      emit("refused", t, phantomsIn({ target: req.url || "", rawHeaders: req.rawHeaders }, byToken), "host_mismatch");
      return answer(res, 421, `the request names another host than the tunnel to ${t.host}:${t.port}`);
    }
    if (!(req.url || "").startsWith("/") && req.url !== "*") return answer(res, 400, "a request inside a tunnel names a path, not a URL");
    const swap = swapRequest({ target: req.url || "/", rawHeaders: req.rawHeaders }, byToken, t.host, t.port);
    if (swap.refused.length) {
      emit("refused", t, swap.refused, "not_in_egress");
      return answer(res, 403, `egress refused: ${swap.refused.join(", ")} may not be sent to ${t.host}:${t.port}`);
    }
    const up = httpsRequest(
      { host: t.host, port: t.port, servername: t.host, method: req.method, path: swap.target, headers: dropHopHeaders(swap.rawHeaders), agent },
      (upRes) => {
        res.writeHead(upRes.statusCode || 502, upRes.statusMessage, redactValues(dropHopHeaders(upRes.rawHeaders), phantoms));
        upRes.on("error", () => res.destroy());
        upRes.pipe(res);
      },
    );
    up.on("error", (err: NodeJS.ErrnoException) => answer(res, 502, `upstream ${t.host}:${t.port} failed (${err.code || "error"})`));
    if (swap.used.length) emit("swapped", t, swap.used, "allowed");
    req.on("error", () => up.destroy());
    req.pipe(up);
  });
  inner.on("upgrade", (_req: IncomingMessage, sock: Socket) => rawAnswer(sock, "501 Not Implemented"));
  inner.on("clientError", (_err, sock: Socket) => sock.destroy());

  // A plain-HTTP request: never swapped, refused when it carries a phantom, otherwise forwarded.
  const outer = createServer((req: IncomingMessage, res: ServerResponse) => {
    const url = req.url || "";
    if (!/^http:\/\//i.test(url)) return answer(res, 400, "send an absolute http:// URL or a CONNECT");
    let parsed: URL;
    try {
      parsed = new URL(url);
    } catch {
      return answer(res, 400, "the URL does not parse");
    }
    const t = { host: normalizeHost(parsed.hostname), port: Number(parsed.port) || 80 };
    const carried = phantomsIn({ target: url, rawHeaders: req.rawHeaders }, byToken);
    if (carried.length) {
      const allowedOverTls = carried.some((n) => (byName.get(n)?.rules || []).some((r) => hostMatches(r, t.host, r.port)));
      emit("refused", t, carried, allowedOverTls ? "plaintext" : "not_in_egress");
      return answer(res, 403, `egress refused: ${carried.join(", ")} ${allowedOverTls ? "leaves only over https" : `may not be sent to ${t.host}:${t.port}`}`);
    }
    const up = httpRequest({ host: t.host, port: t.port, method: req.method, path: `${parsed.pathname}${parsed.search}`, headers: dropHopHeaders(req.rawHeaders), agent: false }, (upRes) => {
      res.writeHead(upRes.statusCode || 502, upRes.statusMessage, dropHopHeaders(upRes.rawHeaders));
      upRes.on("error", () => res.destroy());
      upRes.pipe(res);
    });
    up.on("error", (err: NodeJS.ErrnoException) => answer(res, 502, `upstream ${t.host}:${t.port} failed (${err.code || "error"})`));
    req.on("error", () => up.destroy());
    req.pipe(up);
  });
  outer.on("connection", track);
  outer.on("upgrade", (_req: IncomingMessage, sock: Socket) => rawAnswer(sock, "501 Not Implemented"));
  outer.on("clientError", (_err, sock: Socket) => sock.destroy());

  outer.on("connect", (req: IncomingMessage, sock: Socket, head: Buffer) => {
    const t = parseAuthority(req.url, 443);
    if (!t) return rawAnswer(sock, "400 Bad Request");
    sock.on("error", () => sock.destroy());
    if (!hostAllowed(rules, t.host, t.port)) {
      // Not in any list: a blind tunnel. A phantom sent through it reaches the host as a phantom, and opens nothing.
      let open = false;
      const up = netConnect(t.port, t.host, () => {
        open = true;
        sock.write("HTTP/1.1 200 Connection Established\r\n\r\n");
        if (head.length) up.write(head);
        up.pipe(sock);
        sock.pipe(up);
      });
      track(up);
      up.on("error", () => (open ? sock.destroy() : rawAnswer(sock, "502 Bad Gateway")));
      sock.on("close", () => up.destroy());
      return;
    }
    sock.write("HTTP/1.1 200 Connection Established\r\n\r\n");
    if (head.length) sock.unshift(head);
    const tls = new TLSSocket(sock, {
      isServer: true,
      secureContext: createSecureContext({ key: ca.keyPem, cert: `${ca.issue(t.host)}${ca.certPem}` }),
      ALPNProtocols: ["http/1.1"],
    });
    targets.set(tls, t);
    tls.on("error", () => sock.destroy());
    tls.once("secure", () => inner.emit("connection", tls));
  });

  await new Promise<void>((ok, fail) => {
    outer.once("error", fail);
    outer.listen(0, "127.0.0.1", () => ok());
  });
  const port = (outer.address() as AddressInfo).port;
  return {
    url: `http://127.0.0.1:${port}`,
    port,
    caPem: ca.certPem,
    stats,
    close: async () => {
      outer.close();
      inner.close();
      for (const s of sockets) s.destroy();
      agent.destroy();
    },
  };
}
