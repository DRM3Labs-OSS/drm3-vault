// Human authentication gates: macOS Touch ID ("DRM3 Vault.app"), Linux PAM/TTY, Windows Hello/TTY + agent detector.
import { spawnSync } from "node:child_process";
import { closeSync, existsSync, mkdirSync, openSync, readSync, unlinkSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { requireWindowsAuth } from "./biometric-win.ts";

const SWIFT_TOUCH_ID = `
import Foundation
import LocalAuthentication

let ctx = LAContext()
let reason = ProcessInfo.processInfo.environment["VK_AUTH_REASON"] ?? "unlock DRM3 Vault"
let sem = DispatchSemaphore(value: 0)
var passed = false
var authError: String = ""

var err: NSError?
if ctx.canEvaluatePolicy(.deviceOwnerAuthentication, error: &err) {
  ctx.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { ok, evalErr in
    passed = ok
    if let e = evalErr { authError = e.localizedDescription }
    sem.signal()
  }
  _ = sem.wait(timeout: .now() + 60)
} else {
  authError = err?.localizedDescription ?? "Biometric authentication unavailable"
}

if passed {
  exit(0)
} else {
  fputs((authError.isEmpty ? "Authentication cancelled" : authError) + "\\n", stderr)
  exit(1)
}
`.trim();

const INFO_PLIST = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>com.drm3labs.vault.auth</string>
  <key>CFBundleName</key><string>DRM3 Vault</string>
  <key>CFBundleDisplayName</key><string>DRM3 Vault</string>
  <key>CFBundleExecutable</key><string>drm3-vault</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>0.7.0</string>
  <key>LSUIElement</key><true/>
</dict></plist>
`;

let customBiometricImpl = null;

/** Inject a deterministic human-gate verifier for tests (pass null to restore default). */
export function setBiometricImpl(fn) {
  customBiometricImpl = fn;
}

/** Detect whether the current process is running inside an AI agent harness. */
export function isAgentEnvironment(env = process.env) {
  if (!env) return false;
  if (env.VK_CALLER === "agent") return true;
  return Boolean(
    env.CLAUDECODE ||
      env.ANTIGRAVITY_AGENT ||
      env.CODEX_SANDBOX ||
      env.CURSOR_AGENT,
  );
}

/** Compile and ad-hoc sign a cached headless DRM3 Vault.app bundle for clean Touch ID branding. */
export function ensureMacAuthHelper(opts = {}) {
  const run = opts.runner || spawnSync;
  const baseDir = join(opts.cacheRoot || join(homedir(), ".cache", "drm3-vault"), "auth-v1");
  const appDir = join(baseDir, "DRM3 Vault.app");
  const contentsDir = join(appDir, "Contents");
  const macosDir = join(contentsDir, "MacOS");
  const binPath = join(macosDir, "drm3-vault");
  const plistPath = join(contentsDir, "Info.plist");

  if (existsSync(binPath) && existsSync(plistPath)) {
    return { ok: true, appDir, binPath, plistPath, cached: true };
  }

  const tmpSwift = join(baseDir, `touchid-${process.pid}.swift`);
  try {
    mkdirSync(macosDir, { recursive: true });
    writeFileSync(plistPath, INFO_PLIST, "utf8");
    writeFileSync(tmpSwift, SWIFT_TOUCH_ID + "\n", "utf8");
    const comp = run("/usr/bin/swiftc", ["-O", tmpSwift, "-o", binPath], { encoding: "utf8" });
    if (comp.status !== 0) return { ok: false, error: (comp.stderr || "swiftc_failed").trim() };
    const sign = run("/usr/bin/codesign", ["--force", "--sign", "-", appDir], { encoding: "utf8" });
    if (sign.status !== 0) return { ok: false, error: (sign.stderr || "codesign_failed").trim() };
    return { ok: true, appDir, binPath, plistPath, cached: false };
  } catch (err) {
    return { ok: false, error: err.message };
  } finally {
    try { if (existsSync(tmpSwift)) unlinkSync(tmpSwift); } catch {}
  }
}

function promptDevTty(reason) {
  const fd = openSync("/dev/tty", "r+");
  try {
    writeFileSync(fd, `[DRM3 Vault] Type "unlock" to ${reason}: `, "utf8");
    const buf = Buffer.alloc(128);
    const n = readSync(fd, buf, 0, buf.length, null);
    return buf.subarray(0, n).toString("utf8").trim() === "unlock";
  } finally {
    closeSync(fd);
  }
}

/** Prompt the local human owner (macOS Touch ID via DRM3 Vault.app, or Linux PAM / TTY). */
export function requireTouchId(reason = "unlock DRM3 Vault", opts = {}) {
  if (customBiometricImpl) return customBiometricImpl(reason);
  const env = opts.env || process.env;
  if (isAgentEnvironment(env)) {
    return { ok: false, error: "Human authentication cannot be invoked by an agent process" };
  }

  const platform = opts.platform || process.platform;
  const run = opts.runner || spawnSync;

  if (platform === "darwin") {
    const helper = opts.skipCompile ? { ok: false } : ensureMacAuthHelper(opts);
    const childEnv = { ...env, VK_AUTH_REASON: String(reason) };
    const r = helper.ok
      ? run(helper.binPath, [], { env: childEnv, encoding: "utf8" })
      : run("/usr/bin/swift", ["-e", SWIFT_TOUCH_ID], { env: childEnv, encoding: "utf8" });
    if (r.status === 0) return { ok: true };
    return { ok: false, error: (r.stderr || r.error?.message || "Touch ID rejected").trim() };
  }

  if (platform === "linux") {
    const isTty = opts.isTty ?? Boolean(process.stdin?.isTTY && process.stdout?.isTTY);
    if (!isTty) return { ok: false, error: "Linux human authentication requires an interactive TTY" };
    if ((env.VK_LINUX_AUTH || "sudo") === "tty") {
      try {
        const ok = opts.ttyPrompt ? opts.ttyPrompt(reason) : promptDevTty(reason);
        return ok ? { ok: true } : { ok: false, error: "TTY confirmation rejected" };
      } catch (err) {
        return { ok: false, error: `TTY prompt failed: ${err.message}` };
      }
    }
    const r = run("sudo", ["-k", "-p", `[DRM3 Vault] Password/fingerprint to ${reason}: `, "/usr/bin/true"], {
      stdio: "inherit",
      encoding: "utf8",
    });
    try { run("sudo", ["-K"], { stdio: "ignore" }); } catch {}
    if (r.status === 0) return { ok: true };
    return { ok: false, error: "Linux PAM authentication rejected (set VK_LINUX_AUTH=tty for non-sudo accounts)" };
  }

  if (platform === "win32") {
    return requireWindowsAuth(reason, { env, runner: run, isTty: opts.isTty, ttyPrompt: opts.ttyPrompt });
  }

  return { ok: false, error: `Unsupported platform for human gate: ${platform}` };
}
