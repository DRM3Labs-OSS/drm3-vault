// Windows Credential Manager adapter via advapi32.dll P/Invoke over PowerShell stdin (zero npm deps).
import { spawnSync } from "node:child_process";

const CRED_CS = `
using System;
using System.Runtime.InteropServices;
using System.Text;
public static class VkCred {
  [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
  public struct CREDENTIAL {
    public uint Flags; public uint Type; public string TargetName; public string Comment;
    public System.Runtime.InteropServices.ComTypes.FILETIME LastWritten;
    public uint CredentialBlobSize; public IntPtr CredentialBlob; public uint Persist;
    public uint AttributeCount; public IntPtr Attributes; public string TargetAlias; public string UserName;
  }
  [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
  static extern bool CredWriteW(ref CREDENTIAL cred, uint flags);
  [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
  static extern bool CredReadW(string target, uint type, uint flags, out IntPtr cred);
  [DllImport("advapi32.dll", SetLastError = true)]
  static extern void CredFree(IntPtr buffer);
  public static bool Write(string target, string user, string secret) {
    byte[] bytes = Encoding.UTF8.GetBytes(secret);
    IntPtr blob = Marshal.AllocCoTaskMem(bytes.Length);
    try {
      Marshal.Copy(bytes, 0, blob, bytes.Length);
      var c = new CREDENTIAL {
        Type = 1, TargetName = target, UserName = user,
        CredentialBlob = blob, CredentialBlobSize = (uint)bytes.Length, Persist = 2
      };
      return CredWriteW(ref c, 0);
    } finally { Marshal.FreeCoTaskMem(blob); }
  }
  public static string Read(string target) {
    IntPtr ptr;
    if (!CredReadW(target, 1, 0, out ptr)) return null;
    try {
      var c = (CREDENTIAL)Marshal.PtrToStructure(ptr, typeof(CREDENTIAL));
      if (c.CredentialBlob == IntPtr.Zero || c.CredentialBlobSize == 0) return "";
      byte[] bytes = new byte[c.CredentialBlobSize];
      Marshal.Copy(c.CredentialBlob, bytes, 0, bytes.Length);
      return Encoding.UTF8.GetString(bytes);
    } finally { CredFree(ptr); }
  }
  [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
  static extern bool CredDeleteW(string target, uint type, uint flags);
  public static bool Delete(string target) { return CredDeleteW(target, 1, 0); }
}
`;

export function encodePowerShell(script: string): string {
  return Buffer.from(script, "utf16le").toString("base64");
}

function buildStoreScript(): string {
  return `$ErrorActionPreference='Stop'; Add-Type -TypeDefinition @'\n${CRED_CS}\n'@\n$secret=[Console]::In.ReadToEnd().Trim()\nif(-not [VkCred]::Write($env:VK_CRED_TARGET,$env:VK_CRED_USER,$secret)){exit 1}`;
}

function buildLoadScript(): string {
  return `$ErrorActionPreference='Stop'; Add-Type -TypeDefinition @'\n${CRED_CS}\n'@\n$val=[VkCred]::Read($env:VK_CRED_TARGET)\nif($null -eq $val){exit 2}\n[Console]::Out.Write($val)`;
}

/** Store a JSON identity payload in Windows Credential Manager (secret passed via stdin, never argv). */
export function storeWindowsCredential(
  service: string,
  role: string,
  payload: string,
  opts: { runner?: typeof spawnSync; account?: string; env?: NodeJS.ProcessEnv } = {},
): void {
  const run = opts.runner || spawnSync;
  const label = `${service}/${role}`;
  const target = `drm3-vault:${label}`;
  const user = opts.account || (opts.env || process.env).USERNAME || "drm3";
  const encoded = encodePowerShell(buildStoreScript());
  const res = run("powershell.exe", ["-NoProfile", "-NonInteractive", "-EncodedCommand", encoded], {
    input: payload,
    encoding: "utf8",
    stdio: ["pipe", "pipe", "pipe"],
    env: { ...(opts.env || process.env), VK_CRED_TARGET: target, VK_CRED_USER: user },
  });
  if (res.error && (res.error as NodeJS.ErrnoException).code === "ENOENT") {
    throw new Error("windows_keyring_unavailable: 'powershell.exe' not found (omit --keychain and pass --identity <key-file>)");
  }
  if (res.status !== 0) {
    throw new Error(`keychain_store_failed: ${label} (${(res.stderr || res.error?.message || "exit " + res.status).trim()})`);
  }
}

/** Load a raw JSON identity payload from Windows Credential Manager. */
export function loadWindowsCredential(
  service: string,
  role: string,
  opts: { runner?: typeof spawnSync; env?: NodeJS.ProcessEnv } = {},
): { status: number | null; stdout: string; stderr: string; error?: Error } {
  const run = opts.runner || spawnSync;
  const target = `drm3-vault:${service}/${role}`;
  const encoded = encodePowerShell(buildLoadScript());
  const res = run("powershell.exe", ["-NoProfile", "-NonInteractive", "-EncodedCommand", encoded], {
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
    env: { ...(opts.env || process.env), VK_CRED_TARGET: target },
  });
  if (res.error && (res.error as NodeJS.ErrnoException).code === "ENOENT") {
    throw new Error("windows_keyring_unavailable: 'powershell.exe' not found (omit --keychain and pass --identity <key-file>)");
  }
  return { status: res.status, stdout: res.stdout || "", stderr: res.stderr || "", error: res.error };
}

/** Delete a stored credential from Windows Credential Manager. */
export function deleteWindowsCredential(
  service: string,
  role: string,
  opts: { runner?: typeof spawnSync; env?: NodeJS.ProcessEnv } = {},
): void {
  const run = opts.runner || spawnSync;
  const label = `${service}/${role}`;
  const target = `drm3-vault:${label}`;
  const script = `$ErrorActionPreference='Stop'; Add-Type -TypeDefinition @'\n${CRED_CS}\n'@\nif(-not [VkCred]::Delete($env:VK_CRED_TARGET)){exit 2}`;
  const res = run("powershell.exe", ["-NoProfile", "-NonInteractive", "-EncodedCommand", encodePowerShell(script)], {
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
    env: { ...(opts.env || process.env), VK_CRED_TARGET: target },
  });
  if (res.error && (res.error as NodeJS.ErrnoException).code === "ENOENT") {
    throw new Error("windows_keyring_unavailable: 'powershell.exe' not found");
  }
  if (res.status !== 0) {
    throw new Error(`keychain_delete_failed: ${label} (${(res.stderr || "exit " + res.status).trim()})`);
  }
}
