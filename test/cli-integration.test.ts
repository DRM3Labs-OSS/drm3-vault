import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = resolve(fileURLToPath(import.meta.url), "../..");
const VK = join(ROOT, "bin", "vk.mjs");

function vk(args: string[], opts: { input?: string; env?: NodeJS.ProcessEnv } = {}) {
  const env: NodeJS.ProcessEnv = { ...process.env, ...opts.env };
  delete env.CLAUDECODE;
  delete env.ANTIGRAVITY_AGENT;
  delete env.CODEX_SANDBOX;
  delete env.CURSOR_AGENT;
  delete env.VK_CALLER;
  if (opts.env) Object.assign(env, opts.env);
  return spawnSync(process.execPath, [VK, ...args], {
    input: opts.input,
    encoding: "utf8",
    env,
  });
}

test("CLI lifecycle: init, set, describe, inspect, meta, rotate, verify, audit, and agent policy enforcement", () => {
  const dir = mkdtempSync(join(tmpdir(), "vk-cli-"));
  const idFile = join(dir, ".keys", "owner.key");
  const usesLog = join(dir, "uses.jsonl");
  try {
    const help = vk(["--help", "--store", dir]);
    assert.equal(help.status, 0);
    assert.match(help.stdout, /Windows Hello/);

    assert.equal(vk(["init", "--store", dir, "--synthetic"]).status, 0);

    const setOk = vk(
      [
        "set", "platform:prod", "SYNTH_API_TOKEN",
        "--store", dir, "--identity", idFile,
        "--caller", "agent-ok", "--tier", "write",
        "--owner", "Platform (ops@acme.example)", "--issuer", "Acme Cloud",
        "--desc", "Synthetic API token", "--shape", "^SYNTH_[A-Z0-9_]+$",
      ],
      { input: "SYNTH_VAL_ALPHA\n" },
    );
    assert.equal(setOk.status, 0, setOk.stderr);
    assert.doesNotMatch(setOk.stdout, /SYNTH_VAL_ALPHA/);

    const setSpend = vk(
      [
        "set", "platform:prod", "SYNTH_SPEND_KEY",
        "--store", dir, "--identity", idFile,
        "--caller", "human", "--tier", "spend",
        "--owner", "Finance (fin@acme.example)", "--issuer", "Acme Billing",
        "--desc", "Synthetic billing key",
      ],
      { input: "SYNTH_SPEND_SECRET\n" },
    );
    assert.equal(setSpend.status, 0, setSpend.stderr);

    // Shape mismatch is refused
    const badShape = vk(
      ["set", "platform:prod", "SYNTH_API_TOKEN", "--store", dir, "--identity", idFile],
      { input: "not-matching\n" },
    );
    assert.notEqual(badShape.status, 0);
    assert.match(badShape.stderr, /shape_mismatch/);

    // Invalid scope and key names are refused
    assert.notEqual(vk(["set", "../escape:prod", "SYNTH_X", "--store", dir, "--identity", idFile], { input: "x\n" }).status, 0);
    assert.notEqual(vk(["set", "platform:prod", "lowercase_key", "--store", dir, "--identity", idFile], { input: "x\n" }).status, 0);

    // describe + inspect + audit never print secret values
    const desc = vk(["describe", "platform", "--store", dir]);
    assert.equal(desc.status, 0);
    assert.match(desc.stdout, /SYNTH_API_TOKEN/);
    assert.doesNotMatch(desc.stdout, /SYNTH_VAL_ALPHA/);

    const insp = vk(["inspect", "SYNTH_API_TOKEN", "--store", dir, "--identity", idFile]);
    assert.equal(insp.status, 0);
    assert.doesNotMatch(insp.stdout, /SYNTH_VAL_ALPHA/);

    // rotate updates fingerprint and logs history
    const rot = vk(["rotate", "platform:prod", "SYNTH_API_TOKEN", "--store", dir, "--identity", idFile], { input: "SYNTH_VAL_BETA\n" });
    assert.equal(rot.status, 0, rot.stderr);
    assert.doesNotMatch(rot.stdout, /SYNTH_VAL_BETA/);

    // verify passes
    const ver = vk(["verify", "--store", dir, "--identity", idFile]);
    assert.equal(ver.status, 0);
    assert.equal(JSON.parse(ver.stdout).ok, true);

    // vk run injects allowed key for agent, withholds spend key for agent
    const runAgentOk = vk(
      ["run", "platform:prod", "--store", dir, "--identity", idFile, "--keys", "SYNTH_API_TOKEN", "--", process.execPath, "-e", "process.stdout.write(process.env.SYNTH_API_TOKEN || '')"],
      { env: { CLAUDECODE: "1", VK_USES_LOG: usesLog } },
    );
    assert.equal(runAgentOk.status, 0, runAgentOk.stderr);
    assert.equal(runAgentOk.stdout, "SYNTH_VAL_BETA");

    const runAgentBlocked = vk(
      ["run", "platform:prod", "--store", dir, "--identity", idFile, "--keys", "SYNTH_SPEND_KEY", "--", process.execPath, "-e", "console.log('should-not-run')"],
      { env: { ANTIGRAVITY_AGENT: "1", VK_USES_LOG: usesLog } },
    );
    assert.notEqual(runAgentBlocked.status, 0);
    assert.match(runAgentBlocked.stderr, /policy_withheld/);

    // audit --json works and prints no values
    const audit = vk(["audit", "--json", "--store", dir, "--identity", idFile], { env: { VK_USES_LOG: usesLog } });
    assert.equal(audit.status, 0, audit.stderr);
    assert.doesNotMatch(audit.stdout, /SYNTH_VAL_BETA|SYNTH_SPEND_SECRET/);

    // unknown command exits 64
    const unk = vk(["not-a-command", "--store", dir]);
    assert.equal(unk.status, 64);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
