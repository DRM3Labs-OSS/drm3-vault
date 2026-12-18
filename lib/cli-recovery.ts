// Human-only offline recovery export (`vk recovery export`): prints the recovery identity once and removes it from Keychain.
import { isAgentEnvironment, requireTouchId } from "./biometric.mjs";
import { deleteKeychainIdentity, loadKeychainIdentity } from "./keychain.mjs";
import { readVaultMeta } from "./store.mjs";

export function exportRecoveryIdentity(
  storeDir: string,
  opts: { keep?: boolean; env?: NodeJS.ProcessEnv } = {},
): { identity: Record<string, string>; removedFromKeychain: boolean } {
  const meta = readVaultMeta(storeDir);
  if (!meta.keychain_service) {
    throw new Error("recovery_export_requires_keychain: store has no keychain_service (move recovery.key offline manually)");
  }
  if (!meta.synthetic) {
    if (isAgentEnvironment(opts.env || process.env)) {
      throw new Error("recovery_agent_refused: vk recovery export is human-only and cannot run inside an AI agent session");
    }
    const auth = requireTouchId("export the offline recovery identity", { env: opts.env || process.env });
    if (!auth.ok) throw new Error(`touch_id_refused: ${auth.error}`);
  }
  const identity = loadKeychainIdentity(meta.keychain_service, "recovery");
  let removedFromKeychain = false;
  if (!opts.keep) {
    deleteKeychainIdentity(meta.keychain_service, "recovery");
    removedFromKeychain = true;
  }
  return { identity, removedFromKeychain };
}

export async function handleRecoveryCommand({
  cmd,
  pos,
  opts,
  storeDir,
}: {
  cmd: string;
  pos: string[];
  opts: Record<string, unknown>;
  storeDir: string;
}): Promise<boolean> {
  if (cmd !== "recovery") return false;
  const sub = pos[0];
  if (sub !== "export") throw new Error("usage: vk recovery export [--keep]");
  const res = exportRecoveryIdentity(storeDir, { keep: Boolean(opts.keep) });
  console.log(JSON.stringify(res.identity, null, 2));
  console.error(
    res.removedFromKeychain
      ? "Recovery identity exported and removed from local Keychain. Store it offline (paper or encrypted drive)."
      : "Recovery identity exported (kept in local Keychain because --keep was passed).",
  );
  return true;
}
