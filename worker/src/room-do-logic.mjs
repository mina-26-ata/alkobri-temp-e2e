// ALKOBRI-PROTO v1 — Hibernation-Safe SQLite Durable Object Engine
// Designed so the Durable Object can be evicted from memory at any moment while idle
// and reconstruct 100% of its state upon waking via:
//   - `ctx.storage.sql` (SQLite persistent tables: `room_owner`, `rate_limits`)
//   - `ctx.getWebSockets(tag)` + `ws.deserializeAttachment()` / `ws.serializeAttachment()`
// Zero `setInterval`/`setTimeout` timers are held, preserving full WebSocket Hibernation eligibility.

import {
  MAX_WIRE_PACKET_BYTES,
  computePeerId,
  importEcdsaPublicKeySpki,
  verifyTranscript,
} from "../../proto/crypto-e2ee.mjs";
import { TranscriptLayouts, base64urlDecode } from "../../proto/transcript.mjs";

const RATE_WINDOW_MS = 600_000; // 10 minutes
const MAX_ATTEMPTS_PER_WINDOW = 5;
const CLOCK_SKEW_LIMIT_MS = 120_000;

export function initRoomSqlSchema(sql) {
  sql.exec(`
    CREATE TABLE IF NOT EXISTS room_owner (
      id INTEGER PRIMARY KEY CHECK (id = 1),
      room_id TEXT NOT NULL,
      host_peer_id TEXT NOT NULL,
      host_pub_spki TEXT NOT NULL,
      pairing_open INTEGER NOT NULL DEFAULT 0,
      updated_at_ms INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS rate_limits (
      client_key TEXT NOT NULL,
      ts_ms INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_rate_limits_lookup ON rate_limits (client_key, ts_ms);
  `);
}

function getRoomOwnerRow(sql) {
  const rows = [...sql.exec(`SELECT room_id, host_peer_id, host_pub_spki, pairing_open FROM room_owner WHERE id = 1`)];
  return rows.length > 0 ? rows[0] : null;
}

function upsertRoomOwner(sql, { roomId, hostPeerId, hostPubSpki, pairingOpen, nowMs }) {
  sql.exec(
    `INSERT INTO room_owner (id, room_id, host_peer_id, host_pub_spki, pairing_open, updated_at_ms)
     VALUES (1, ?, ?, ?, ?, ?)
     ON CONFLICT(id) DO UPDATE SET
       pairing_open = excluded.pairing_open,
       updated_at_ms = excluded.updated_at_ms`,
    roomId,
    hostPeerId,
    hostPubSpki,
    pairingOpen ? 1 : 0,
    nowMs
  );
}

function checkAndRecordRateLimit(sql, clientKey, nowMs) {
  const cutoff = nowMs - RATE_WINDOW_MS;
  sql.exec(`DELETE FROM rate_limits WHERE ts_ms < ?`, cutoff);
  const rows = [
    ...sql.exec(
      `SELECT COUNT(*) AS cnt, MIN(ts_ms) AS oldest FROM rate_limits WHERE client_key = ? AND ts_ms >= ?`,
      clientKey,
      cutoff
    ),
  ];
  const cnt = Number(rows[0]?.cnt ?? 0);
  if (cnt >= MAX_ATTEMPTS_PER_WINDOW) {
    const oldest = Number(rows[0]?.oldest ?? nowMs);
    return { allowed: false, retryAfterMs: Math.max(1000, RATE_WINDOW_MS - (nowMs - oldest)) };
  }
  sql.exec(`INSERT INTO rate_limits (client_key, ts_ms) VALUES (?, ?)`, clientKey, nowMs);
  return { allowed: true, retryAfterMs: 0 };
}

function findHostSocket(ctx) {
  const hosts = ctx.getWebSockets("host");
  return hosts.length > 0 ? hosts[0] : null;
}

function findViewerSocketById(ctx, targetSocketId) {
  for (const ws of ctx.getWebSockets("viewer")) {
    const att = ws.deserializeAttachment();
    if (att && att.socketId === targetSocketId) {
      return ws;
    }
  }
  return null;
}

function sendJsonSafe(ws, obj) {
  try {
    ws.send(JSON.stringify(obj));
  } catch {
    // Ignore send errors on closing sockets
  }
}

export function attachHibernatablePeer(ctx, serverWs, { role, clientIp, socketId }) {
  if (role === "host") {
    for (const oldHost of ctx.getWebSockets("host")) {
      try {
        oldHost.close(1000, "Superseded by newer host connection");
      } catch {}
    }
  }
  ctx.acceptWebSocket(serverWs, [role]);
  serverWs.serializeAttachment({
    role,
    clientIp,
    socketId,
    authenticated: false,
    activeViewerSocketId: null,
  });
}

export async function handleHibernatedMessage(ctx, ws, message, nowMs = Date.now()) {
  const sql = ctx.storage.sql;
  const att = ws.deserializeAttachment();
  if (!att) {
    ws.close(1008, "Missing socket attachment");
    return;
  }

  // Binary WebSocket message => opaque E2EE packet (`AAD || Ciphertext || GCM_Tag`).
  if (message instanceof ArrayBuffer || message instanceof Uint8Array) {
    const bytes = message instanceof Uint8Array ? message : new Uint8Array(message);
    if (bytes.byteLength > MAX_WIRE_PACKET_BYTES) {
      sendJsonSafe(ws, {
        type: "error",
        v: 1,
        code: "E_PAYLOAD_TOO_LARGE",
        message: `Relay binary frame exceeds ${MAX_WIRE_PACKET_BYTES} bytes`,
      });
      return;
    }

    if (att.role === "host") {
      if (!att.authenticated || !att.activeViewerSocketId) return;
      const target = findViewerSocketById(ctx, att.activeViewerSocketId);
      if (target) {
        try {
          target.send(bytes);
        } catch {}
      }
    } else if (att.role === "viewer") {
      const hostWs = findHostSocket(ctx);
      const hostAtt = hostWs?.deserializeAttachment();
      if (!hostWs || !hostAtt?.authenticated || hostAtt.activeViewerSocketId !== att.socketId) {
        sendJsonSafe(ws, {
          type: "error",
          v: 1,
          code: "E_UNPAIRED_PEER",
          message: "No active approved session for binary relay",
        });
        return;
      }
      try {
        hostWs.send(bytes);
      } catch {}
    }
    return;
  }

  if (typeof message !== "string" || message.length > 65536) {
    sendJsonSafe(ws, { type: "error", v: 1, code: "E_PAYLOAD_TOO_LARGE", message: "Invalid signaling frame" });
    return;
  }

  let msg;
  try {
    msg = JSON.parse(message);
  } catch {
    sendJsonSafe(ws, { type: "error", v: 1, code: "E_PROTO_VERSION", message: "Invalid JSON" });
    return;
  }

  if (!msg || msg.v !== 1) {
    sendJsonSafe(ws, { type: "error", v: 1, code: "E_PROTO_VERSION", message: "Unsupported protocol version" });
    return;
  }

  if (att.role === "host") {
    await handleHostSignaling(ctx, sql, ws, att, msg, nowMs);
  } else if (att.role === "viewer") {
    await handleViewerSignaling(ctx, sql, ws, att, msg, nowMs);
  }
}

async function handleHostSignaling(ctx, sql, hostWs, att, msg, nowMs) {
  if (msg.type === "host_register") {
    let spkiBytes, sigBytes;
    try {
      spkiBytes = base64urlDecode(msg.host_pub_spki);
      sigBytes = base64urlDecode(msg.sig);
    } catch {
      sendJsonSafe(hostWs, { type: "error", v: 1, code: "E_SIG_INVALID", message: "Malformed key or signature" });
      return;
    }

    if (Math.abs(nowMs - Number(msg.ts_ms)) > CLOCK_SKEW_LIMIT_MS) {
      sendJsonSafe(hostWs, { type: "error", v: 1, code: "E_CHALLENGE_EXPIRED", message: "Timestamp out of range" });
      return;
    }

    const peerId = await computePeerId(spkiBytes);
    const existingOwner = getRoomOwnerRow(sql);
    if (existingOwner && existingOwner.host_peer_id !== peerId) {
      sendJsonSafe(hostWs, { type: "error", v: 1, code: "E_SIG_INVALID", message: "Room belongs to a different host key" });
      return;
    }

    let pubKey;
    try {
      pubKey = await importEcdsaPublicKeySpki(spkiBytes);
    } catch {
      sendJsonSafe(hostWs, { type: "error", v: 1, code: "E_SIG_INVALID", message: "Invalid P-256 SPKI" });
      return;
    }

    const transcript = TranscriptLayouts.hostRegister({
      v: 1,
      roomId: String(msg.room_id || ""),
      hostPubSpki: spkiBytes,
      pairingOpen: Boolean(msg.pairing_open),
      tsMs: Number(msg.ts_ms),
    });
    const valid = await verifyTranscript(pubKey, transcript, sigBytes);
    if (!valid) {
      sendJsonSafe(hostWs, { type: "error", v: 1, code: "E_SIG_INVALID", message: "host_register signature invalid" });
      return;
    }

    upsertRoomOwner(sql, {
      roomId: String(msg.room_id),
      hostPeerId: peerId,
      hostPubSpki: msg.host_pub_spki,
      pairingOpen: Boolean(msg.pairing_open),
      nowMs,
    });

    att.authenticated = true;
    hostWs.serializeAttachment(att);
    sendJsonSafe(hostWs, { type: "host_registered", v: 1, room_id: msg.room_id });
    return;
  }

  if (!att.authenticated) {
    sendJsonSafe(hostWs, { type: "error", v: 1, code: "E_SIG_INVALID", message: "Host must register first" });
    return;
  }

  const targetSocketId = msg.to_viewer_socket_id;
  if (!targetSocketId) return;
  const viewerWs = findViewerSocketById(ctx, targetSocketId);
  if (!viewerWs) return;

  if (msg.type === "session_approved") {
    att.activeViewerSocketId = targetSocketId;
    hostWs.serializeAttachment(att);
  } else if (msg.type === "session_end" || msg.type === "error") {
    if (att.activeViewerSocketId === targetSocketId) {
      att.activeViewerSocketId = null;
      hostWs.serializeAttachment(att);
    }
  }

  const cleanMsg = { ...msg };
  delete cleanMsg.to_viewer_socket_id;
  sendJsonSafe(viewerWs, cleanMsg);
}

async function handleViewerSignaling(ctx, sql, viewerWs, att, msg, nowMs) {
  const hostWs = findHostSocket(ctx);
  const hostAtt = hostWs?.deserializeAttachment();
  const owner = getRoomOwnerRow(sql);

  if (!hostWs || !hostAtt?.authenticated || !owner) {
    sendJsonSafe(viewerWs, { type: "error", v: 1, code: "E_HOST_STOPPED", message: "Host is not online" });
    return;
  }

  if (msg.type === "viewer_hello") {
    const rl = checkAndRecordRateLimit(sql, att.clientIp || "unknown", nowMs);
    if (!rl.allowed) {
      sendJsonSafe(viewerWs, {
        type: "error",
        v: 1,
        code: "E_RATE_LIMITED",
        message: "Rate limit exceeded",
        retry_after_ms: rl.retryAfterMs,
      });
      return;
    }
    if (msg.mode === "pair" && Number(owner.pairing_open) !== 1) {
      sendJsonSafe(viewerWs, {
        type: "error",
        v: 1,
        code: "E_PAIRING_CLOSED",
        message: "Host is not accepting new pairings",
      });
      return;
    }
  }

  sendJsonSafe(hostWs, {
    ...msg,
    from_viewer_socket_id: att.socketId,
  });
}

export function handleHibernatedClose(ctx, ws) {
  const att = ws.deserializeAttachment();
  if (!att) return;

  if (att.role === "host") {
    for (const vws of ctx.getWebSockets("viewer")) {
      sendJsonSafe(vws, { type: "error", v: 1, code: "E_HOST_STOPPED", message: "Host disconnected" });
    }
  } else if (att.role === "viewer") {
    const hostWs = findHostSocket(ctx);
    if (hostWs) {
      const hostAtt = hostWs.deserializeAttachment();
      if (hostAtt && hostAtt.activeViewerSocketId === att.socketId) {
        hostAtt.activeViewerSocketId = null;
        hostWs.serializeAttachment(hostAtt);
      }
      sendJsonSafe(hostWs, {
        type: "viewer_disconnected",
        v: 1,
        viewer_socket_id: att.socketId,
      });
    }
  }
}
