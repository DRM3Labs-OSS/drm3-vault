#!/usr/bin/env node
// The `vk` entry: every caller, wrapper and doc names this path. The CLI is bin/vk-cli.ts, run by Node's type
// stripping; Node's notice that the feature is experimental is held back here so it never prints on each command.
const emit = process.emitWarning;
process.emitWarning = (w, ...rest) => (/Type Stripping/.test(String(w)) ? undefined : emit.call(process, w, ...rest));
await import("./vk-cli.ts");
