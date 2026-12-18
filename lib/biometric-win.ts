// Windows Hello human gate (WinRT UserConsentVerifier) + TTY fallback & cross-platform browser open.
import { spawn, spawnSync } from "node:child_process";
import { readSync, writeSync } from "node:fs";
import { encodePowerShell } from "./keychain-win.ts";

const HELLO_PS = `
$ErrorActionPreference = 'Stop'
$reason = if ($env:VK_AUTH_REASON) { $env:VK_AUTH_REASON } else { 'unlock DRM3 Vault' }
Add-Type -AssemblyName System.Runtime.WindowsRuntime
$null = [Windows.Security.Credentials.UI.UserConsentVerifier,Windows.Security.Credentials.UI,ContentType=WindowsRuntime]
$asTaskGeneric = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {
  $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation\`1'
})[0]
function Await-WinRT($op, $t) {
  $task = $asTaskGeneric.MakeGenericMethod($t).Invoke($null, @($op))
  $task.Wait() | Out-Null
  return $task.Result
}
$avail = Await-WinRT ([Windows.Security.Credentials.UI.UserConsentVerifier]::CheckAvailabilityAsync()) ([Windows.Security.Credentials.UI.UserConsentVerifierAvailability])
if ($avail -ne [Windows.Security.Credentials.UI.UserConsentVerifierAvailability]::Available) {
  [Console]::Error.WriteLine("unavailable:$avail")
  exit 3
}
$res = Await-WinRT ([Windows.Security.Credentials.UI.UserConsentVerifier]::RequestVerificationAsync($reason)) ([Windows.Security.Credentials.UI.UserConsentVerificationResult])
if ($res -eq [Windows.Security.Credentials.UI.UserConsentVerificationResult]::Verified) { exit 0 }
[Console]::Error.WriteLine("Windows Hello rejected: $res")
exit 1
`.trim();

function promptConsoleTty(reason: string): boolean {
  writeSync(1, `[DRM3 Vault] Type "unlock" to ${reason}: `);
  const buf = Buffer.alloc(128);
  const n = readSync(0, buf, 0, buf.length, null);
  return buf.subarray(0, n).toString("utf8").trim() === "unlock";
}

/** Verify local human presence on Windows via Windows Hello (or interactive TTY with VK_WIN_AUTH=tty). */
export function requireWindowsAuth(
  reason: string,
  opts: {
    env?: NodeJS.ProcessEnv;
    runner?: typeof spawnSync;
    isTty?: boolean;
    ttyPrompt?: (reason: string) => boolean;
  } = {},
): { ok: boolean; error?: string } {
  const env = opts.env || process.env;
  const run = opts.runner || spawnSync;
  const isTty = opts.isTty ?? Boolean(process.stdin?.isTTY && process.stdout?.isTTY);

  const runTty = () => {
    if (!isTty) return { ok: false, error: "Windows human authentication requires an interactive console" };
    try {
      const ok = opts.ttyPrompt ? opts.ttyPrompt(reason) : promptConsoleTty(reason);
      return ok ? { ok: true } : { ok: false, error: "Console confirmation rejected" };
    } catch (err) {
      return { ok: false, error: `Console prompt failed: ${(err as Error).message}` };
    }
  };

  if ((env.VK_WIN_AUTH || "hello") === "tty") return runTty();

  const encoded = encodePowerShell(HELLO_PS);
  const r = run("powershell.exe", ["-NoProfile", "-NonInteractive", "-EncodedCommand", encoded], {
    env: { ...env, VK_AUTH_REASON: String(reason) },
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
  });
  if (r.status === 0) return { ok: true };
  if (r.status === 3 || (r.error && (r.error as NodeJS.ErrnoException).code === "ENOENT")) {
    if (isTty) return runTty();
    return {
      ok: false,
      error: "Windows Hello unavailable (enable Windows Hello or run in an interactive console with VK_WIN_AUTH=tty)",
    };
  }
  return { ok: false, error: (r.stderr || r.error?.message || "Windows Hello rejected").trim() };
}

/** Open a localhost URL in the user's default browser on macOS, Linux, or Windows. */
export function openBrowserUrl(
  url: string,
  opts: { platform?: string; spawner?: typeof spawn } = {},
): void {
  const platform = opts.platform || process.platform;
  const sp = opts.spawner || spawn;
  let cmd: string;
  let args: string[];
  if (platform === "darwin") {
    cmd = "open";
    args = [url];
  } else if (platform === "win32") {
    cmd = "cmd.exe";
    args = ["/c", "start", "", url];
  } else if (platform === "linux") {
    cmd = "xdg-open";
    args = [url];
  } else {
    return;
  }
  const child = sp(cmd, args, { detached: true, stdio: "ignore" });
  child?.unref?.();
}
