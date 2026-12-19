// The egress proxy's certificate authority: made in memory for one run, never written to disk as a private key, and
// limited by X.509 name constraints to the hosts in the run's egress lists, so a copy of its certificate vouches for
// nothing else. Owns: the CA, the per-host leaf certificates, and the trust bundle a child is pointed at.
// Does not own: the proxy (lib/egress-proxy.ts) or the DER bytes (lib/der.ts).
import { createHash, generateKeyPairSync, randomBytes, sign, type KeyObject } from "node:crypto";
import { getCACertificates, rootCertificates } from "node:tls";
import { bits, bool, ctx, octets, oid, pem, seq, set, uint, utcTime, utf8 } from "./der.ts";
import type { HostRule } from "./egress.ts";

const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
const DAY = 24 * HOUR;
const CA_LIFETIME = 30 * DAY;
const LEAF_LIFETIME = DAY;
const ECDSA_SHA256 = seq(oid("1.2.840.10045.4.3.2"));

export type ProxyCa = {
  certPem: string;
  /** The leaf key, PKCS#8 PEM, shared by every leaf of this run. */
  keyPem: string;
  /** The names the CA may vouch for (its permitted subtrees). */
  permitted: string[];
  /** A leaf for one allowed host, chained to the CA, cached until an hour before it expires. */
  issue(host: string): string;
};

const ec = () => generateKeyPairSync("ec", { namedCurve: "P-256" });
const spki = (k: KeyObject) => k.export({ type: "spki", format: "der" }) as Buffer;
const keyId = (der: Buffer) => createHash("sha256").update(der).digest().subarray(0, 20);
const ext = (id: string, critical: boolean, value: Buffer) => seq(oid(id), ...(critical ? [bool(true)] : []), octets(value));
const dn = (cn: string) => seq(set(seq(oid("2.5.4.10"), utf8("drm3-vault egress proxy"))), set(seq(oid("2.5.4.3"), utf8(cn))));

function serial(): Buffer {
  const s = randomBytes(16);
  s[0] = (s[0] & 0x7f) | 0x01;
  return s;
}

function certificate(p: { issuer: Buffer; subject: Buffer; from: Date; to: Date; key: Buffer; extensions: Buffer[]; signer: KeyObject }): string {
  const tbs = seq(
    ctx(0, true, uint(Buffer.from([2]))),
    uint(serial()),
    ECDSA_SHA256,
    p.issuer,
    seq(utcTime(p.from), utcTime(p.to)),
    p.subject,
    p.key,
    ctx(3, true, seq(...p.extensions)),
  );
  return pem("CERTIFICATE", seq(tbs, ECDSA_SHA256, bits(sign("sha256", tbs, p.signer))));
}

/** The names a CA for these rules may vouch for: each host, and for `*.host` the host's subtree. */
export function permittedNames(rules: HostRule[]): string[] {
  return [...new Set(rules.map((r) => r.host))].sort();
}

/**
 * A CA for one run. Its name constraints permit only `permitted` (a DNS name constraint covers the name and every
 * name below it) and exclude every IPv4 and IPv6 address, so a leaf it signs for any other name fails validation.
 */
export function createProxyCa(rules: HostRule[], now = new Date()): ProxyCa {
  const permitted = permittedNames(rules);
  if (!permitted.length) throw new Error("proxy_ca_no_hosts: a proxy CA needs at least one allowed host");
  const ca = ec();
  const leafKey = ec();
  const caSpki = spki(ca.publicKey);
  const caKeyId = keyId(caSpki);
  const caName = dn(`vk egress proxy CA ${randomBytes(4).toString("hex")}`);
  const caFrom = new Date(now.getTime() - 5 * MINUTE);
  const caTo = new Date(now.getTime() + CA_LIFETIME);
  const nameConstraints = seq(
    ctx(0, true, ...permitted.map((h) => seq(ctx(2, false, Buffer.from(h, "ascii"))))),
    ctx(1, true, seq(ctx(7, false, Buffer.alloc(8))), seq(ctx(7, false, Buffer.alloc(32)))),
  );
  const certPem = certificate({
    issuer: caName,
    subject: caName,
    from: caFrom,
    to: caTo,
    key: caSpki,
    signer: ca.privateKey,
    extensions: [
      ext("2.5.29.19", true, seq(bool(true), uint(Buffer.from([0])))),
      ext("2.5.29.15", true, bits(Buffer.from([0x06]), 1)),
      ext("2.5.29.14", false, octets(caKeyId)),
      ext("2.5.29.30", true, nameConstraints),
    ],
  });
  const leafSpki = spki(leafKey.publicKey);
  const leaves = new Map<string, { pem: string; until: number }>();

  function issue(host: string): string {
    const name = String(host).toLowerCase();
    const cached = leaves.get(name);
    const t = Date.now();
    if (cached && cached.until - t > HOUR) return cached.pem;
    const to = new Date(Math.min(t + LEAF_LIFETIME, caTo.getTime()));
    const leafPem = certificate({
      issuer: caName,
      subject: dn(name),
      from: new Date(t - 5 * MINUTE),
      to,
      key: leafSpki,
      signer: ca.privateKey,
      extensions: [
        ext("2.5.29.19", true, seq()),
        ext("2.5.29.15", true, bits(Buffer.from([0x80]), 7)),
        ext("2.5.29.37", false, seq(oid("1.3.6.1.5.5.7.3.1"))),
        ext("2.5.29.17", false, seq(ctx(2, false, Buffer.from(name, "ascii")))),
        ext("2.5.29.35", false, seq(ctx(0, false, caKeyId))),
      ],
    });
    leaves.set(name, { pem: leafPem, until: to.getTime() });
    return leafPem;
  }

  return { certPem, keyPem: leafKey.privateKey.export({ type: "pkcs8", format: "pem" }) as string, permitted, issue };
}

/** The child's trust bundle: the roots it already trusts, then the run's CA. For tools that replace, not extend. */
export function trustBundle(caPem: string): string {
  const roots = new Set<string>();
  for (const type of ["default", "system"] as const) {
    try {
      for (const c of getCACertificates(type)) roots.add(c.trim());
    } catch {
      // a store this Node cannot read adds nothing
    }
  }
  if (!roots.size) for (const c of rootCertificates) roots.add(c.trim());
  return `${[...roots].join("\n")}\n${caPem}`;
}
