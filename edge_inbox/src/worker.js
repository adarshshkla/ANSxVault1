// edge_inbox/src/worker.js
// Cloudflare Worker entry point for ENTANGLE Serverless Edge Inbox.
// Routes every request to a single consistent SQLite-backed Durable Object (`EdgeInboxDO`)
// paired with R2 object storage for opaque encrypted envelope chunks.

import { EdgeInboxDO } from "./store.js";

export { EdgeInboxDO };

const INBOX_DO_NAME = "entangle-global-inbox-v1";

function getInboxStub(env) {
  const id = env.INBOX_DO.idFromName(INBOX_DO_NAME);
  return env.INBOX_DO.get(id);
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    // Block external callers from hitting internal cron maintenance endpoints.
    if (url.pathname.startsWith("/__internal/")) {
      return new Response(JSON.stringify({ detail: "Not found." }), {
        status: 404,
        headers: { "Content-Type": "application/json", "X-Content-Type-Options": "nosniff" },
      });
    }
    return getInboxStub(env).fetch(request);
  },

  async scheduled(_event, env, ctx) {
    const stub = getInboxStub(env);
    ctx.waitUntil(
      stub.fetch(new Request("https://internal/__internal/cleanup", { method: "POST" }))
    );
  },
};
