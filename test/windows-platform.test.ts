import test from "node:test";
import assert from "node:assert/strict";
import { generateIdentity } from "../lib/crypto.ts";
import { loadKeychainIdentity, storeKeychainIdentity } from "../lib/keychain.mjs";
import { requireTouchId } from "../lib/biometric.mjs";
import { openBrowserUrl } from "../lib/biometric-win.ts";
import { usesPath } from "../lib/key-uses.ts";

test("Windows Credential Manager store/load round-trips via stdin (never argv) and handles ENOENT", () => {
  const id = generateIdentity("win-owner");
  const vault = new Map<string, string>();
  const seenCalls: Array<{ bin: string; args: string[]; target?: string; hasSecretInArgs: boolean }> = [];

  const mockRunner = (bin: string, args: string[], opts: { input?: string; env?: NodeJS.ProcessEnv }) => {
    const target = opts.env?.VK_CRED_TARGET || "";
    seenCalls.push({ bin, args, target, hasSecretInArgs: args.join(" ").includes(id.sec) });
    if (opts.input) {
      vault.set(target, opts.input);
      return { status: 0, stdout: "", stderr: "" };
    }
    const found = vault.get(target);
    if (!found) return { status: 2, stdout: "", stderr: "" };
    return { status: 0, stdout: found, stderr: "" };
  };

  storeKeychainIdentity("acme/prod", "owner", id, { platform: "win32", runner: mockRunner, env: { USERNAME: "alice" } });
  const loaded = loadKeychainIdentity("acme/prod", "owner", { platform: "win32", runner: mockRunner, env: {} });
  assert.deepEqual(loaded, id);
  assert.equal(seenCalls.length, 2);
  assert.equal(seenCalls[0].bin, "powershell.exe");
  assert.equal(seenCalls[0].target, "drm3-vault:acme/prod/owner");
  assert.equal(seenCalls[0].hasSecretInArgs, false, "secret identity must never appear in argv");

  assert.throws(
    () => loadKeychainIdentity("acme/prod", "missing", { platform: "win32", runner: mockRunner, env: {} }),
    /keychain_not_found/,
  );

  const missingPs = () => ({ status: null, error: Object.assign(new Error("ENOENT"), { code: "ENOENT" }) });
  assert.throws(
    () => storeKeychainIdentity("acme/prod", "owner", id, { platform: "win32", runner: missingPs, env: {} }),
    /windows_keyring_unavailable/,
  );
  assert.throws(
    () => loadKeychainIdentity("acme/prod", "owner", { platform: "win32", runner: missingPs, env: {} }),
    /windows_keyring_unavailable/,
  );
});

test("Windows human gate blocks agents, passes reason via env to Windows Hello, and supports TTY fallback", () => {
  const blocked = requireTouchId("unlock UI", { platform: "win32", env: { CLAUDECODE: "1" } });
  assert.equal(blocked.ok, false);
  assert.match(blocked.error || "", /agent/i);

  let helloReason = "";
  const okHello = requireTouchId("unlock Inspector UI", {
    platform: "win32",
    env: {},
    runner: (_bin: string, _args: string[], opts: { env?: NodeJS.ProcessEnv }) => {
      helloReason = opts.env?.VK_AUTH_REASON || "";
      return { status: 0, stdout: "", stderr: "" };
    },
  });
  assert.equal(okHello.ok, true);
  assert.equal(helloReason, "unlock Inspector UI");

  const rejectedHello = requireTouchId("unlock UI", {
    platform: "win32",
    env: {},
    runner: () => ({ status: 1, stdout: "", stderr: "Windows Hello rejected: Canceled" }),
  });
  assert.equal(rejectedHello.ok, false);
  assert.match(rejectedHello.error || "", /Canceled/);

  // Unavailable Windows Hello (exit 3) falls back to TTY when interactive, errors when non-TTY
  const fallbackNoTty = requireTouchId("unlock UI", {
    platform: "win32",
    env: {},
    isTty: false,
    runner: () => ({ status: 3, stdout: "", stderr: "unavailable:NotConfiguredForUser" }),
  });
  assert.equal(fallbackNoTty.ok, false);
  assert.match(fallbackNoTty.error || "", /Windows Hello unavailable/);

  const fallbackTty = requireTouchId("unlock UI", {
    platform: "win32",
    env: {},
    isTty: true,
    runner: () => ({ status: 3, stdout: "", stderr: "unavailable:DeviceNotPresent" }),
    ttyPrompt: () => true,
  });
  assert.equal(fallbackTty.ok, true);

  const explicitTty = requireTouchId("unlock UI", {
    platform: "win32",
    env: { VK_WIN_AUTH: "tty" },
    isTty: true,
    ttyPrompt: () => false,
  });
  assert.equal(explicitTty.ok, false);
  assert.match(explicitTty.error || "", /rejected/i);
});

test("openBrowserUrl dispatches per platform and usesPath honors LOCALAPPDATA on win32", () => {
  const launched: Array<[string, string[]]> = [];
  const spawner = (cmd: string, args: string[]) => {
    launched.push([cmd, args]);
    return { unref() {} };
  };

  openBrowserUrl("http://127.0.0.1:4242/auth/tok", { platform: "darwin", spawner: spawner as never });
  openBrowserUrl("http://127.0.0.1:4242/auth/tok", { platform: "linux", spawner: spawner as never });
  openBrowserUrl("http://127.0.0.1:4242/auth/tok", { platform: "win32", spawner: spawner as never });

  assert.deepEqual(launched, [
    ["open", ["http://127.0.0.1:4242/auth/tok"]],
    ["xdg-open", ["http://127.0.0.1:4242/auth/tok"]],
    ["cmd.exe", ["/c", "start", "", "http://127.0.0.1:4242/auth/tok"]],
  ]);

  const winLog = usesPath("win32", { LOCALAPPDATA: "/tmp/localappdata" });
  assert.match(winLog, /localappdata[\\/]drm3-vault[\\/]uses\.jsonl$/);
  const overrideLog = usesPath("win32", { LOCALAPPDATA: "/tmp/localappdata", VK_USES_LOG: "/tmp/custom.jsonl" });
  assert.equal(overrideLog, "/tmp/custom.jsonl");
});
