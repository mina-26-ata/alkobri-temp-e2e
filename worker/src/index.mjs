// Cloudflare Worker + SQLite-Backed Durable Object Entrypoint (`alkobri-relay`)
// Uses Official WebSocket Hibernation API (`ctx.acceptWebSocket` + `webSocketMessage` / `webSocketClose`).

import { DurableObject } from "cloudflare:workers";
import {
  attachHibernatablePeer,
  handleHibernatedClose,
  handleHibernatedMessage,
  initRoomSqlSchema,
} from "./room-do-logic.mjs";

const ROOM_ID_REGEX = /^[A-Za-z0-9_-]{16,44}$/;

function relayTokenOk(header, secret) {
  if (!header || !secret) return false;
  const offered = header.split(",").map((x) => x.trim());
  if (!offered.includes("alkobri.v1")) return false;
  const tok = offered.find((x) => x.startsWith("tok."));
  if (!tok) return false;
  const given = tok.slice(4);
  // constant-time compare (length folded into the diff)
  let diff = given.length ^ secret.length;
  for (let i = 0; i < secret.length; i++) diff |= (given.charCodeAt(i) || 0) ^ secret.charCodeAt(i);
  return diff === 0;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname === "/health") {
      return Response.json({
        ok: true,
        service: "alkobri-relay",
        uiHostedHere: false,
        protocolVersion: 1,
      });
    }

    // Optional relay credential. When env.RELAY_TOKEN (a Cloudflare secret) is set, a WebSocket upgrade must offer the
    // subprotocols "alkobri.v1" and "tok.<token>" in Sec-WebSocket-Protocol. The token never appears in the URL; the server
    // selects only "alkobri.v1" so the token is never echoed back. Anything else gets 404 BEFORE a Durable Object is created.
    // (Plain Worker requests still count toward the daily Worker quota: add a Cloudflare rate-limit rule.)
    const path = url.pathname;
    if (env.RELAY_TOKEN && !relayTokenOk(request.headers.get("Sec-WebSocket-Protocol"), env.RELAY_TOKEN)) {
      return new Response("Not Found", { status: 404 });
    }

    const match = path.match(/^\/ws\/room\/([A-Za-z0-9_-]+)$/);
    if (!match) {
      return Response.json(
        { error: "Not Found — Al-Kobri UI must be run locally on the Assistant side." },
        { status: 404 }
      );
    }

    const roomId = match[1];
    if (!ROOM_ID_REGEX.test(roomId)) {
      return Response.json({ error: "Invalid room_id format" }, { status: 400 });
    }

    if (request.headers.get("Upgrade")?.toLowerCase() !== "websocket") {
      return Response.json({ error: "Expected Upgrade: websocket" }, { status: 426 });
    }

    const role = url.searchParams.get("role");
    if (role !== "host" && role !== "viewer") {
      return Response.json({ error: "role must be host or viewer" }, { status: 400 });
    }

    const id = env.ROOMS.idFromName(roomId);
    const stub = env.ROOMS.get(id);
    return stub.fetch(request);
  },
};

export class RoomDurableObject extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    initRoomSqlSchema(this.ctx.storage.sql);
    // Protocol-level text "ping" -> "pong" handled at Cloudflare edge without waking the DO
    this.ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair("ping", "pong"));
  }

  async fetch(request) {
    const url = new URL(request.url);
    const role = url.searchParams.get("role");
    if (role !== "host" && role !== "viewer") {
      return Response.json({ error: "role must be host or viewer" }, { status: 400 });
    }

    const clientIp =
      request.headers.get("CF-Connecting-IP") ||
      request.headers.get("X-Forwarded-For") ||
      "0.0.0.0";

    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);
    const socketId = crypto.randomUUID();

    attachHibernatablePeer(this.ctx, server, { role, clientIp, socketId });
    const offered = (request.headers.get("Sec-WebSocket-Protocol") || "").split(",").map((x) => x.trim());
    const headers = offered.includes("alkobri.v1") ? { "Sec-WebSocket-Protocol": "alkobri.v1" } : {};
    return new Response(null, { status: 101, webSocket: client, headers });
  }

  async webSocketMessage(ws, message) {
    await handleHibernatedMessage(this.ctx, ws, message, Date.now());
  }

  async webSocketClose(ws, code, reason) {
    handleHibernatedClose(this.ctx, ws);
    try {
      ws.close(code, reason);
    } catch {}
  }

  async webSocketError(ws) {
    handleHibernatedClose(this.ctx, ws);
    try {
      ws.close(1011, "WebSocket error");
    } catch {}
  }
}
