// CLI handlers for `vk device`: one vault on more than one Mac.
//   vk device init [--label <name>]   on the NEW Mac: make its identity in its own Keychain, print its join code
//   vk device add <join code>         on a Mac that opens the vault: seal every file to that Mac (one Touch ID)
//   vk device remove <device id>      take a Mac out: re-seal every file without it (one Touch ID)
//   vk device list                    who can open the vault and how many files each is sealed to (any caller)
// init, add and remove are refused in an agent session on a real store. None prints a private key or a value.
//
// The Keychain slot `<service>/owner` holds THIS Mac's identity: the vault's owner key (id `owner`) on the first Mac,
// the Mac's own device key (id `device-...`) on an added Mac. Every reader of the slot (vk, or a wrapper around it) works on
// both Macs unchanged; vault.json says which recipient is which.
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { hostname } from "node:os";
import { join } from "node:path";
import { isAgentEnvironment, requireTouchId } from "./biometric.mjs";
import { addDevice, deviceFingerprint, joinCode, listDevices, newDeviceIdentity, parseJoinCode, removeDevice, vaultFiles } from "./device.ts";
import { loadKeychainIdentity, storeKeychainIdentity } from "./keychain.mjs";
import { readVaultMeta } from "./store.mjs";

export const MACHINE_SLOT = "owner";
const say = (s: string) => console.error(`vk: ${s}`);

/** The human gate: refused in an agent session on a real store; with `reason`, one Touch ID (or PAM) too. */
export function deviceGate(meta: any, reason: string | null, env: NodeJS.ProcessEnv = process.env, ask = requireTouchId) {
  if (meta.synthetic) return { ok: true, synthetic: true };
  if (isAgentEnvironment(env)) {
    throw new Error("human_only: vk device changes which Macs can open the vault; run it in your own Terminal, never from an agent session");
  }
  if (reason) {
    const auth = ask(reason);
    if (!auth.ok) throw new Error(`touch_id_refused: ${auth.error}`);
  }
  return { ok: true, synthetic: false };
}

/** The identity this Mac already holds in its Keychain slot, or null. */
function heldIdentity(service: string) {
  try {
    return loadKeychainIdentity(service, MACHINE_SLOT);
  } catch (err: any) {
    if (/^keychain_not_found/.test(err.message)) return null;
    throw err;
  }
}

/** `vk device init`: this Mac's identity, made once and never overwritten. Prints its public join code. */
export function deviceInit({ storeDir, label, env = process.env }: any) {
  const meta = readVaultMeta(storeDir);
  deviceGate(meta, null, env);
  let identity: any;
  let reused = false;
  if (meta.synthetic) {
    const p = join(storeDir, ".keys", "device.key");
    if (existsSync(p)) [identity, reused] = [JSON.parse(readFileSync(p, "utf8")), true];
    else {
      identity = newDeviceIdentity(label || hostname());
      mkdirSync(join(storeDir, ".keys"), { recursive: true });
      writeFileSync(p, JSON.stringify(identity, null, 2) + "\n", { mode: 0o600 });
    }
  } else {
    if (!meta.keychain_service) throw new Error("no_keychain_service: this store keeps no identity in a Keychain");
    const held = heldIdentity(meta.keychain_service);
    if (held && !String(held.id).startsWith("device-")) {
      throw new Error(`this_mac_opens_the_vault: this Mac already holds the vault's ${held.id} identity; run vk device init on the new Mac`);
    }
    if (held) [identity, reused] = [held, true];
    else {
      identity = newDeviceIdentity(label || hostname());
      storeKeychainIdentity(meta.keychain_service, MACHINE_SLOT, identity);
    }
  }
  const fingerprint = deviceFingerprint(identity.pub);
  const inVault = (meta.recipients || []).some((r: any) => r.id === identity.id && r.pub === identity.pub);
  return { ok: true, device: { id: identity.id, label: identity.label || "", fingerprint }, reused, in_vault: inVault, join_code: joinCode(identity) };
}

export function deviceAdd({ storeDir, code, identity, env = process.env, ask = requireTouchId, loadIdentity }: any) {
  const device = parseJoinCode(code);
  const meta = readVaultMeta(storeDir);
  const n = vaultFiles(storeDir).length;
  deviceGate(meta, `add the Mac "${device.label}" (${device.fingerprint}) to the vault and seal all ${n} files to it`, env, ask);
  return { ok: true, ...addDevice({ storeDir, identity: identity || loadIdentity(), device }) };
}

export function deviceRemove({ storeDir, id, identity, env = process.env, ask = requireTouchId, loadIdentity }: any) {
  const meta = readVaultMeta(storeDir);
  const rec = (meta.recipients || []).find((r: any) => r.id === id);
  if (!rec) throw new Error(`device_not_found: ${id} is not in the vault (vk device list)`);
  deviceGate(meta, `take the Mac "${rec.label || id}" (${deviceFingerprint(rec.pub)}) out of the vault and seal every file again without it`, env, ask);
  return { ok: true, ...removeDevice({ storeDir, identity: identity || loadIdentity(), id }) };
}

export async function handleDeviceCommand({ cmd, pos, opts, storeDir, resolveIdentity }: any): Promise<boolean> {
  if (cmd !== "device") return false;
  const sub = pos[0];
  const loadIdentity = () => resolveIdentity(storeDir, opts.identity);
  const git = `git -C ${storeDir}`;
  if (sub === "init") {
    const r = deviceInit({ storeDir, label: opts.label });
    say(`${r.reused ? "this Mac already holds" : "made"} ${r.device.id} ("${r.device.label}"), fingerprint ${r.device.fingerprint}${r.in_vault ? "; it already opens the vault" : ""}`);
    if (!r.in_vault) say("carry the join_code below to a Mac that opens the vault and run there: vk device add <join_code>");
    console.log(JSON.stringify(r, null, 2));
  } else if (sub === "add") {
    if (!pos[1]) throw new Error("usage: vk device add <join code from vk device init on the new Mac>");
    const d = parseJoinCode(pos[1]);
    say(`the Mac "${d.label}" (${d.id}), fingerprint ${d.fingerprint}: it must match what the new Mac printed`);
    const r = deviceAdd({ storeDir, code: pos[1], loadIdentity });
    say(`sealed ${r.sealed} of ${r.files} files to ${d.id} (${r.already} already were)`);
    console.log(JSON.stringify({ ...r, next: [`${git} add vault.json scopes harvests`, `${git} commit -m "devices: add ${d.id}"`, `${git} push`, "on the new Mac: git pull in the store, then vk verify"] }, null, 2));
  } else if (sub === "remove") {
    if (!pos[1]) throw new Error("usage: vk device remove <device id> (vk device list names them)");
    const r = deviceRemove({ storeDir, id: pos[1], loadIdentity });
    say(`${pos[1]} can no longer open the current files (${r.resealed} sealed again). It could read every value until now and git history keeps the old files: rotate what matters`);
    console.log(JSON.stringify({ ...r, next: [`${git} add vault.json scopes harvests`, `${git} commit -m "devices: remove ${pos[1]}"`, `${git} push`] }, null, 2));
  } else if (sub === "list" || !sub) {
    console.log(JSON.stringify(listDevices(storeDir), null, 2));
  } else {
    throw new Error(`unknown device command: ${sub} (init, add, remove, list)`);
  }
  return true;
}
