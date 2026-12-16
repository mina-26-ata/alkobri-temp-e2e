// ALKOBRI-PROTO v1 — Hibernation-Safe SQLite Durable Object Engine
// Designed so the Durable Object can be evicted from memory at any moment while idle
// and reconstruct 100% of its state upon waking via:
//   - `ctx.storage.sql` (SQLite persistent table: `room_owner`)
//   - `ctx.getWebSockets(tag)` + `ws.deserializeAttachment()` / `ws.serializeAttachment()`
// Zero `setInterval`/`setTimeout` timers are held, preserving full WebSocket Hibernation eligibility.

import {
  MAX_WIRE_PACKET_BYTES,
  computePeerId,
  importEcdsaPublicKeySpki,
  verifyTranscript,
} from "../../proto/crypto-e2ee.mjs";
import { TranscriptLayouts, base64urlDecode } from "../../proto/transcript.mjs";

const CLOCK_SKEW_LIMIT_MS = 120_000;

export function initRoomSqlSchema(sql) {
  sql.exec(`
    CREATE TABLE IF NOT EXISTS room_owner (
      id INTEGER PRIMARY KEY CHECK (id = 1),
      room_id TEXT NOT NULL,
      host_peer_id TEXT NOT NULL,
      host_pub_spki TEXT NOT NULL,
      pairing_open INTEGER NOT NULL DEFAULT 0,
      active_host_socket_id TEXT,
      updated_at_ms INTEGER NOT NULL
    );
  `);
  // Rooms created before v4.2.0 do not have the column yet; ALTER throws once it is there, which is fine.
  try {
    sql.exec(`ALTER TABLE room_owner ADD COLUMN active_host_socket_id TEXT`);
  } catch {}
}

function getRoomOwnerRow(sql) {
  const rows = [
    ...sql.exec(
      `SELECT room_id, host_peer_id, host_pub_spki, pairing_open, active_host_socket_id FROM room_owner WHERE id = 1`
    ),
  ];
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

// v4.2.0: a stale stored socket id must never win over a live host socket, and this lookup must never close a
// live host. It returns the socket whose id is stored when that socket is still live; otherwise it returns a live
// host socket (preferring an authenticated one) and writes that socket's id into the room row, so the stale id is
// overwritten instead of kept. Genuine supersedes (a new host connection, a duplicate host_register) stay as they are.
function getActiveHostSocket(ctx, sql) {
  const owner = getRoomOwnerRow(sql);
  if (!owner) return null;
  const stored = owner.active_host_socket_id || null;
  let fallback = null;
  let fallbackAtt = null;
  for (const ws of ctx.getWebSockets("host")) {
    const att = ws.deserializeAttachment();
    if (!att) continue;
    if (stored && att.socketId === stored) return ws;
    if (!fallback || (!fallbackAtt.authenticated && att.authenticated)) {
      fallback = ws;
      fallbackAtt = att;
    }
  }
  if (!fallback) return null;
  sql.exec(
    `UPDATE room_owner SET active_host_socket_id = ?, updated_at_ms = ? WHERE id = 1`,
    fallbackAtt.socketId,
    Date.now()
  );
  return fallback;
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
      const hostWs = getActiveHostSocket(ctx, sql);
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
    sql.exec(`UPDATE room_owner SET active_host_socket_id = ?, updated_at_ms = ? WHERE id = 1`, att.socketId, nowMs);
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
  const hostWs = getActiveHostSocket(ctx, sql);
  const hostAtt = hostWs?.deserializeAttachment();
  const owner = getRoomOwnerRow(sql);

  if (!hostWs || !hostAtt?.authenticated || !owner) {
    sendJsonSafe(viewerWs, { type: "error", v: 1, code: "E_HOST_STOPPED", message: "Host is not online" });
    return;
  }

  if (msg.type === "viewer_hello") {
    // v4.2.0: the per-client connection cap is gone. A reconnect is never refused for rate.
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
    // v4.2.0: clear the stored id only when the socket that closed is the one stored.
    try {
      const owner = getRoomOwnerRow(ctx.storage.sql);
      if (owner && owner.active_host_socket_id === att.socketId) {
        ctx.storage.sql.exec(`UPDATE room_owner SET active_host_socket_id = NULL, updated_at_ms = ? WHERE id = 1`, Date.now());
      }
    } catch {}
    for (const vws of ctx.getWebSockets("viewer")) {
      sendJsonSafe(vws, { type: "error", v: 1, code: "E_HOST_STOPPED", message: "Host disconnected" });
    }
  } else if (att.role === "viewer") {
    const hostWs = getActiveHostSocket(ctx, ctx.storage.sql);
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
