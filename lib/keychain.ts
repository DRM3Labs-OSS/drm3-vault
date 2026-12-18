// OS keychain adapters: macOS Keychain (/usr/bin/security), Linux Secret Service (secret-tool), and Windows Credential Manager.
import { spawnSync } from "node:child_process";
import { deleteWindowsCredential, loadWindowsCredential, storeWindowsCredential } from "./keychain-win.ts";

let customKeychainImpl = null;
let customRunner = null;

/** Inject a deterministic Keychain mock for unit tests (pass null to restore default). */
export function setKeychainImpl(impl) {
  customKeychainImpl = impl;
}

/** Inject a deterministic CLI runner for unit tests (pass null to restore spawnSync). */
export function setKeychainRunner(fn) {
  customRunner = fn;
}

function runCmd(runner, bin, args, opts) {
  const fn = runner || customRunner || spawnSync;
  return fn(bin, args, opts);
}

/** Store an identity JSON object in the OS keychain (`<service>/<role>`). */
export function storeKeychainIdentity(service, role, identityObj, opts = {}) {
  if (!service || !role) throw new Error("keychain service and role are required");
  if (customKeychainImpl) return customKeychainImpl.store(service, role, identityObj);
  const platform = opts.platform || process.platform;
  const label = `${service}/${role}`;
  const payload = JSON.stringify(identityObj);

  if (platform === "darwin") {
    const account = opts.account || process.env.USER || "drm3";
    const res = runCmd(opts.runner, "/usr/bin/security", ["add-generic-password", "-U", "-a", account, "-s", label, "-w", payload], {
      stdio: ["ignore", "pipe", "pipe"],
      encoding: "utf8",
    });
    if (res.status !== 0) {
      throw new Error(`keychain_store_failed: ${label} (${(res.stderr || "exit " + res.status).trim()})`);
    }
    return;
  }

  if (platform === "linux") {
    const res = runCmd(
      opts.runner,
      "secret-tool",
      ["store", "--label", `DRM3 Vault (${label})`, "application", "drm3-vault", "service", service, "role", role],
      { input: payload, encoding: "utf8", stdio: ["pipe", "pipe", "pipe"] },
    );
    if (res.error?.code === "ENOENT") {
      throw new Error("linux_keyring_unavailable: 'secret-tool' not found (install via 'sudo apt install libsecret-tools' on Ubuntu/Debian, or omit --keychain and use a mode-0600 --identity key file)");
    }
    if (res.status !== 0) {
      throw new Error(`keychain_store_failed: ${label} (${(res.stderr || res.error?.message || "exit " + res.status).trim()})`);
    }
    return;
  }

  if (platform === "win32") {
    storeWindowsCredential(service, role, payload, { runner: opts.runner || customRunner, account: opts.account, env: opts.env });
    return;
  }

  throw new Error(`unsupported_keychain_platform: ${platform} (omit --keychain and pass --identity <key-file>)`);
}

/** Load an identity JSON object from the OS keychain (`<service>/<role>`). */
export function loadKeychainIdentity(service, role = "owner", opts = {}) {
  if (!service || !role) throw new Error("keychain service and role are required");
  if (customKeychainImpl) return customKeychainImpl.load(service, role);
  const platform = opts.platform || process.platform;
  const label = `${service}/${role}`;

  let res: { status: number | null; stdout: string; stderr: string; error?: NodeJS.ErrnoException };
  if (platform === "darwin") {
    const account = opts.account || process.env.USER || "drm3";
    res = runCmd(opts.runner, "/usr/bin/security", ["find-generic-password", "-a", account, "-s", label, "-w"], {
      stdio: ["ignore", "pipe", "pipe"],
      encoding: "utf8",
    });
  } else if (platform === "linux") {
    res = runCmd(opts.runner, "secret-tool", ["lookup", "application", "drm3-vault", "service", service, "role", role], {
      stdio: ["ignore", "pipe", "pipe"],
      encoding: "utf8",
    });
    if (res.error?.code === "ENOENT") {
      throw new Error("linux_keyring_unavailable: 'secret-tool' not found (install via 'sudo apt install libsecret-tools' on Ubuntu/Debian, or omit --keychain and use a mode-0600 --identity key file)");
    }
  } else if (platform === "win32") {
    res = loadWindowsCredential(service, role, { runner: opts.runner || customRunner, env: opts.env });
  } else {
    throw new Error(`unsupported_keychain_platform: ${platform} (omit --keychain and pass --identity <key-file>)`);
  }

  if (res.status !== 0 || !res.stdout) {
    throw new Error(`keychain_not_found: ${label}`);
  }
  let parsed: { id?: string; pub?: string; sec?: string } | undefined;
  try {
    parsed = JSON.parse(res.stdout.trim());
  } catch {
    throw new Error(`keychain_corrupt: ${label}`);
  }
  if (!parsed?.id || !parsed?.pub || !parsed?.sec) {
    throw new Error(`keychain_invalid_identity: ${label}`);
  }
  return parsed;
}

/** Delete an identity JSON object from the OS keychain (`<service>/<role>`). */
export function deleteKeychainIdentity(service, role, opts = {}) {
  if (!service || !role) throw new Error("keychain service and role are required");
  if (customKeychainImpl?.remove) return customKeychainImpl.remove(service, role);
  const platform = opts.platform || process.platform;
  const label = `${service}/${role}`;
  if (platform === "darwin") {
    const account = opts.account || process.env.USER || "drm3";
    const res = runCmd(opts.runner, "/usr/bin/security", ["delete-generic-password", "-a", account, "-s", label], {
      stdio: ["ignore", "pipe", "pipe"],
      encoding: "utf8",
    });
    if (res.status !== 0) throw new Error(`keychain_delete_failed: ${label}`);
    return;
  }
  if (platform === "linux") {
    const res = runCmd(opts.runner, "secret-tool", ["clear", "application", "drm3-vault", "service", service, "role", role], {
      stdio: ["ignore", "pipe", "pipe"],
      encoding: "utf8",
    });
    if (res.error?.code === "ENOENT") throw new Error("linux_keyring_unavailable: 'secret-tool' not found");
    if (res.status !== 0) throw new Error(`keychain_delete_failed: ${label}`);
    return;
  }
  if (platform === "win32") {
    deleteWindowsCredential(service, role, { runner: opts.runner || customRunner, env: opts.env });
    return;
  }
  throw new Error(`unsupported_keychain_platform: ${platform}`);
}
