import test from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ensureMacAuthHelper, requireTouchId } from "../lib/biometric.mjs";
import { loadKeychainIdentity, storeKeychainIdentity } from "../lib/keychain.mjs";

test("ensureMacAuthHelper compiles and signs DRM3 Vault.app bundle cleanly", { skip: process.platform !== "darwin" }, () => {
  const cacheRoot = mkdtempSync(join(tmpdir(), "vk-auth-cache-"));
  try {
    const first = ensureMacAuthHelper({ cacheRoot });
    assert.equal(first.ok, true, first.error);
    assert.equal(first.cached, false);
    assert.equal(existsSync(first.binPath), true);
    const plist = readFileSync(first.plistPath, "utf8");
    assert.match(plist, /<key>CFBundleDisplayName<\/key><string>DRM3 Vault<\/string>/);
    assert.match(plist, /<key>LSUIElement<\/key><true\/>/);

    const second = ensureMacAuthHelper({ cacheRoot });
    assert.equal(second.ok, true);
    assert.equal(second.cached, true);
    assert.equal(second.binPath, first.binPath);
  } finally {
    rmSync(cacheRoot, { recursive: true, force: true });
  }
});

test("Linux secret-tool keychain store/load round-trips and reports ENOENT cleanly", () => {
  const saved = new Map();
  const calls = [];
  const attrKey = (args, start) => {
    const kv = {};
    for (let i = start; i + 1 < args.length; i += 2) kv[args[i]] = args[i + 1];
    return `${kv.application}:${kv.service}:${kv.role}`;
  };
  const runner = (bin, args, opts) => {
    calls.push({ bin, args });
    if (args[0] === "store") {
      saved.set(attrKey(args, 3), opts.input);
      return { status: 0, stdout: "", stderr: "" };
    }
    if (args[0] === "lookup") {
      const val = saved.get(attrKey(args, 1));
      return val ? { status: 0, stdout: val, stderr: "" } : { status: 1, stdout: "", stderr: "" };
    }
    return { status: 1 };
  };

  const identity = { id: "id-1", pub: "pub-1", sec: "sec-1" };
  storeKeychainIdentity("acme/prod", "owner", identity, { platform: "linux", runner });
  const loaded = loadKeychainIdentity("acme/prod", "owner", { platform: "linux", runner });
  assert.deepEqual(loaded, identity);
  assert.equal(calls[0].bin, "secret-tool");
  assert.equal(calls[1].bin, "secret-tool");

  const missingTool = () => ({ status: null, error: Object.assign(new Error("not found"), { code: "ENOENT" }) });
  assert.throws(
    () => loadKeychainIdentity("acme/prod", "owner", { platform: "linux", runner: missingTool }),
    /linux_keyring_unavailable/,
  );
});

test("Linux human gate blocks agents and non-TTY, clears sudo ticket, and supports tty mode", () => {
  const blockedAgent = requireTouchId("unlock", { platform: "linux", env: { CLAUDECODE: "1" }, isTty: true });
  assert.equal(blockedAgent.ok, false);
  assert.match(blockedAgent.error, /agent process/);

  const blockedNonTty = requireTouchId("unlock", { platform: "linux", env: {}, isTty: false });
  assert.equal(blockedNonTty.ok, false);
  assert.match(blockedNonTty.error, /interactive TTY/);

  const sudoCalls = [];
  const sudoRunner = (bin, args) => {
    sudoCalls.push([bin, ...args]);
    return { status: 0 };
  };
  const okSudo = requireTouchId("unlock the Inspector UI", { platform: "linux", env: {}, isTty: true, runner: sudoRunner });
  assert.equal(okSudo.ok, true);
  assert.equal(sudoCalls.length, 2);
  assert.deepEqual(sudoCalls[0].slice(0, 2), ["sudo", "-k"]);
  assert.deepEqual(sudoCalls[1], ["sudo", "-K"]);

  const okTty = requireTouchId("unlock", {
    platform: "linux",
    env: { VK_LINUX_AUTH: "tty" },
    isTty: true,
    ttyPrompt: () => true,
  });
  assert.equal(okTty.ok, true);

  const deniedTty = requireTouchId("unlock", {
    platform: "linux",
    env: { VK_LINUX_AUTH: "tty" },
    isTty: true,
    ttyPrompt: () => false,
  });
  assert.equal(deniedTty.ok, false);
});
