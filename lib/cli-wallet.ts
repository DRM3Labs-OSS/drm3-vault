// CLI handler for `vk wallet new <scope:env> <NAME> [--label <text>]`. Agent-safe: public keys only. Prints the
// address, the names and the bundle path; never the key. The owner takes the bundle in with `vk recover <bundle>`.
import { splitTarget } from "./cli-ops.mjs";
import { sealNewWallet } from "./wallet.ts";

const USAGE = "usage: vk wallet new <scope:env> <NAME> [--label <text>]";

export async function handleWalletCommand({ cmd, pos, opts, storeDir }: any): Promise<boolean> {
  if (cmd !== "wallet") return false;
  if (pos[0] !== "new" || !pos[1] || !pos[2]) throw new Error(USAGE);
  const { scope, env } = splitTarget(pos[1]);
  const res = await sealNewWallet({ storeDir, scope, env, name: pos[2], label: opts.label });
  console.error(`vk: new wallet ${res.address} sealed to the vault (not yet in ${scope}:${env})`);
  console.error(`vk: take it in, in your own Terminal: vk recover ${res.bundle}`);
  console.error("vk: fund the address only after the recover succeeds");
  console.log(JSON.stringify({ ok: true, ...res, next: `vk recover ${res.bundle}` }, null, 2));
  return true;
}
