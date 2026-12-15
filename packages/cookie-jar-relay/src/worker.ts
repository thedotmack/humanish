// Cookie Jar relay Worker. Static approver app files (public/) are served by
// Workers Static Assets before this code runs; wrangler.toml sends only
// /api/* and /ws/* here (run_worker_first). Everything jar-scoped is handed to
// that jar's Relay Durable Object. Routes:
//   POST /api/jars                     create a jar -> { jar_id, mac_device_secret }
//   GET  /api/push/vapid-public-key    for PushManager.subscribe
//   GET  /ws/mac/<jar>                 the Mac's WebSocket (Bearer mac_device_secret)
//   *    /api/jars/<jar>/...           phone API (see protocol.ts relayPaths)
//   GET  / , /pair/<jar>/<code> , /a/<jar>/<decision> , /manifest.webmanifest , /sw.js  static app

import type { CreateJarResponse, VapidPublicKeyResponse } from "./protocol.js";
import { relayPaths } from "./protocol.js";
import { randomTokenHex } from "./crypto-util.js";
import type { RelayEnv } from "./relay-env.js";

export { Relay } from "./relay-durable-object.js";

// 16 random bytes = 128 bits: jar ids appear in links, so they must not be guessable.
const JAR_ID_BYTES = 16;

export default {
  async fetch(request: Request, env: RelayEnv): Promise<Response> {
    const url = new URL(request.url);

    if (url.pathname === relayPaths.createJar && request.method === "POST") {
      const jarId = randomTokenHex(JAR_ID_BYTES);
      const created: CreateJarResponse = await env.RELAY.getByName(jarId).claimNewJar(jarId);
      return Response.json(created, { status: 201 });
    }

    if (url.pathname === relayPaths.vapidPublicKey && request.method === "GET") {
      const body: VapidPublicKeyResponse = { vapid_public_key: env.VAPID_PUBLIC_KEY };
      return Response.json(body);
    }

    // /ws/mac/<jar> and /api/jars/<jar>/...
    const jarScopedPath = /^\/(?:ws\/mac|api\/jars)\/([A-Za-z0-9_-]+)(?:\/|$)/.exec(url.pathname);
    if (jarScopedPath) return env.RELAY.getByName(jarScopedPath[1]!).fetch(request);

    if (url.pathname.startsWith("/api/") || url.pathname.startsWith("/ws/")) {
      return Response.json({ error: "no such route" }, { status: 404 });
    }
    // Page paths normally never reach the Worker (assets are served first),
    // but serve them the same way if one does (e.g. in tests via SELF).
    return env.ASSETS.fetch(request);
  },
} satisfies ExportedHandler<RelayEnv>;
