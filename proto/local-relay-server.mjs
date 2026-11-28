// Zero-Dependency Local WebSocket Relay Server (`ws://127.0.0.1:8787`)
// Uses the exact same `worker/src/room-do-logic.mjs` engine as the Cloudflare Worker
// so you can test `alkobri.exe` <-> Trusted Browser Viewer locally or in an isolated VM
// before deploying to Cloudflare Workers.

import { createHash, randomUUID } from "node:crypto";
import { createServer } from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  attachHibernatablePeer,
  handleHibernatedClose,
  handleHibernatedMessage,
  initRoomSqlSchema,
} from "../worker/src/room-do-logic.mjs";

const WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

function createInMemoryRoomContext() {
  let roomOwner = null;
  let rateLimits = [];
  const sockets = new Set();

  const sql = {
    exec(query, ...params) {
      const q = query.trim().replace(/\s+/g, " ");
      if (q.startsWith("CREATE TABLE")) return [];
      if (q.startsWith("SELECT room_id, host_peer_id")) return roomOwner ? [{ ...roomOwner }] : [];
      if (q.startsWith("INSERT INTO room_owner")) {
        const [room_id, host_peer_id, host_pub_spki, pairing_open, updated_at_ms] = params;
        if (!roomOwner) roomOwner = { room_id, host_peer_id, host_pub_spki, pairing_open, updated_at_ms };
        else {
          roomOwner.pairing_open = pairing_open;
          roomOwner.updated_at_ms = updated_at_ms;
        }
        return [];
      }
      if (q.startsWith("DELETE FROM rate_limits")) {
        rateLimits = rateLimits.filter((r) => r.ts_ms >= params[0]);
        return [];
      }
      if (q.startsWith("SELECT COUNT(*) AS cnt")) {
        const [clientKey, cutoff] = params;
        const m = rateLimits.filter((r) => r.client_key === clientKey && r.ts_ms >= cutoff);
        return [{ cnt: m.length, oldest: m.length ? Math.min(...m.map((x) => x.ts_ms)) : null }];
      }
      if (q.startsWith("INSERT INTO rate_limits")) {
        rateLimits.push({ client_key: params[0], ts_ms: params[1] });
        return [];
      }
      return [];
    },
  };

  const ctx = {
    storage: { sql },
    acceptWebSocket(ws, tags = []) {
      ws._tags = [...tags];
      sockets.add(ws);
    },
    getWebSockets(tag) {
      return [...sockets].filter((s) => !s.closed && (!tag || s._tags.includes(tag)));
    },
  };
  initRoomSqlSchema(sql);
  return { ctx, sockets };
}

function encodeWsFrame(opcode, payloadBytes) {
  const len = payloadBytes.byteLength;
  let hdr;
  if (len < 126) {
    hdr = Buffer.alloc(2);
    hdr[0] = 0x80 | opcode;
    hdr[1] = len;
  } else if (len <= 65535) {
    hdr = Buffer.alloc(4);
    hdr[0] = 0x80 | opcode;
    hdr[1] = 126;
    hdr.writeUInt16BE(len, 2);
  } else {
    hdr = Buffer.alloc(10);
    hdr[0] = 0x80 | opcode;
    hdr[1] = 127;
    hdr.writeBigUInt64BE(BigInt(len), 2);
  }
  return Buffer.concat([hdr, Buffer.from(payloadBytes.buffer, payloadBytes.byteOffset, payloadBytes.byteLength)]);
}

export function createLocalRelayHttpServer() {
  const rooms = new Map();

  const server = createServer((req, res) => {
    if (req.url === "/health") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true, mode: "local-relay" }));
      return;
    }
    res.writeHead(426, { "Content-Type": "text/plain" });
    res.end("Upgrade Required");
  });

  server.on("upgrade", (req, socket) => {
    const u = new URL(req.url || "/", "http://127.0.0.1");
    const m = u.pathname.match(/^\/ws\/room\/([A-Za-z0-9_-]{16,44})$/);
    const role = u.searchParams.get("role");
    const wsKey = req.headers["sec-websocket-key"];
    if (!m || (role !== "host" && role !== "viewer") || !wsKey) {
      socket.write("HTTP/1.1 400 Bad Request\r\n\r\n");
      socket.destroy();
      return;
    }

    const roomId = m[1];
    if (!rooms.has(roomId)) {
      rooms.set(roomId, createInMemoryRoomContext());
    }
    const room = rooms.get(roomId);

    const accept = createHash("sha1").update(wsKey + WS_GUID).digest("base64");
    socket.write(
      `HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`
    );

    let attJson = "null";
    const wsAdapter = {
      _tags: [],
      closed: false,
      serializeAttachment(obj) {
        attJson = JSON.stringify(obj);
      },
      deserializeAttachment() {
        return JSON.parse(attJson);
      },
      send(data) {
        if (this.closed) return;
        if (typeof data === "string") {
          socket.write(encodeWsFrame(0x01, Buffer.from(data, "utf8")));
        } else {
          const bytes = data instanceof Uint8Array ? data : new Uint8Array(data);
          socket.write(encodeWsFrame(0x02, bytes));
        }
      },
      close() {
        if (this.closed) return;
        this.closed = true;
        room.sockets.delete(this);
        try {
          socket.end(encodeWsFrame(0x08, new Uint8Array(0)));
        } catch {}
      },
    };

    attachHibernatablePeer(room.ctx, wsAdapter, {
      role,
      clientIp: req.socket.remoteAddress || "127.0.0.1",
      socketId: randomUUID(),
    });

    let rxBuf = Buffer.alloc(0);
    let fragOpcode = 0;
    let fragParts = [];

    socket.on("data", (chunk) => {
      rxBuf = Buffer.concat([rxBuf, chunk]);
      while (rxBuf.length >= 2) {
        const fin = (rxBuf[0] & 0x80) !== 0;
        const opcode = rxBuf[0] & 0x0f;
        const masked = (rxBuf[1] & 0x80) !== 0;
        let len = rxBuf[1] & 0x7f;
        let off = 2;

        if (len === 126) {
          if (rxBuf.length < 4) return;
          len = rxBuf.readUInt16BE(2);
          off = 4;
        } else if (len === 127) {
          if (rxBuf.length < 10) return;
          len = Number(rxBuf.readBigUInt64BE(2));
          off = 10;
        }

        const maskLen = masked ? 4 : 0;
        if (rxBuf.length < off + maskLen + len) return;

        const payload = Buffer.from(rxBuf.subarray(off + maskLen, off + maskLen + len));
        if (masked) {
          const mask = rxBuf.subarray(off, off + 4);
          for (let i = 0; i < payload.length; i++) payload[i] ^= mask[i & 3];
        }
        rxBuf = rxBuf.subarray(off + maskLen + len);

        if (opcode === 0x08) {
          handleHibernatedClose(room.ctx, wsAdapter);
          wsAdapter.close();
          return;
        }
        if (opcode === 0x09) {
          socket.write(encodeWsFrame(0x0a, payload));
          continue;
        }
        if (opcode === 0x0a) continue;

        if (opcode === 0x01 || opcode === 0x02) {
          fragOpcode = opcode;
          fragParts = [payload];
        } else if (opcode === 0x00) {
          fragParts.push(payload);
        }

        if (fin && (fragOpcode === 0x01 || fragOpcode === 0x02)) {
          const full = Buffer.concat(fragParts);
          fragParts = [];
          const msgArg = fragOpcode === 0x01 ? full.toString("utf8") : new Uint8Array(full);
          handleHibernatedMessage(room.ctx, wsAdapter, msgArg, Date.now()).catch(() => {});
        }
      }
    });

    const onDisconnect = () => {
      if (!wsAdapter.closed) {
        handleHibernatedClose(room.ctx, wsAdapter);
        wsAdapter.closed = true;
        room.sockets.delete(wsAdapter);
      }
    };
    socket.on("close", onDisconnect);
    socket.on("error", onDisconnect);
  });

  return server;
}

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url))) {
  const port = Number(process.env.ALKOBRI_RELAY_PORT || 8787);
  const host = process.env.ALKOBRI_RELAY_HOST || "127.0.0.1";
  const srv = createLocalRelayHttpServer();
  srv.listen(port, host, () => {
    console.log(`Al-Kobri Local Relay listening on ws://${host}:${port}`);
  });
}
