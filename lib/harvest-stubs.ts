// The one-off harvest version's main module: a stub of every class and handler the Worker exports (none runs at 0%)
// and the run's handler. Names only; no secret value passes through this module.
import type { HarvestConfig } from "./harvest-core.ts";

/**
 * A stub for each handler the Worker exports besides fetch: Cloudflare refuses a version that drops one a binding needs
 * (a queue consumer without `queue`: error 11001, the inference queue on 2026-12-14). None runs at 0%; if one did, a
 * queue batch goes back to its queue unacknowledged and mail is refused for its sender to try again.
 */
export const HANDLER_STUBS: Record<string, string> = {
  queue: "async queue(batch) { batch.retryAll(); }",
  scheduled: "async scheduled() {}",
  email: "async email() { throw new Error(\"not served by the harvest version\"); }",
  tail: "async tail() {}",
};

/** The events Cloudflare calls a Worker's default export for, by name. One of these with no stub above refuses the
 *  harvest before any upload. */
export const EVENT_HANDLERS = new Set(["fetch", "connect", "queue", "scheduled", "email", "tail", "tailStream", "trace", "alarm", "test"]);

/**
 * The stub for one name Cloudflare lists among the Worker's handlers, or null when there is none. Cloudflare lists every
 * function on the default export, so a name that is no event is a plain method of it (a Worker's own
 * `handle`, seen 2026-12-14): nothing in Cloudflare calls it, and its stub throws if anything does.
 */
export function handlerStub(name: string): string | null {
  if (Object.hasOwn(HANDLER_STUBS, name)) return HANDLER_STUBS[name];
  if (EVENT_HANDLERS.has(name) || name === "__proto__" || !/^[A-Za-z_$][\w$]*$/.test(name)) return null;
  return `${name}() { throw new Error("not served by the harvest version"); }`;
}

/** The main module: a stub of every class and handler the Worker exports (none runs at 0%) and the run's handler. */
export function harvestMainJs(cfg: HarvestConfig, classNames: string[], handlers: string[] = []): string {
  const stubs = classNames.map(
    (c) => `export class ${c} { constructor(ctx, env) {} async fetch() { return new Response(null, { status: 503 }); } }`,
  );
  const extra = handlers
    .map((h) => {
      const stub = handlerStub(h);
      if (!stub) throw new Error(`unexpected_handler: no stub for a ${h} handler`);
      return `, ${stub}`;
    })
    .join("");
  return [`import { makeHarvestHandler } from "./harvest-core.mjs";`, ...stubs, `export default { ...makeHarvestHandler(${JSON.stringify(cfg)})${extra} };`, ""].join("\n");
}
