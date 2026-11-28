// ALKOBRI-PROTO v1 — Reference SQLite-Backed Durable Object Core Logic
// Models WebSocket Hibernation attachment state + SQLite-backed owner & rate-limit tables
// without holding in-memory timers (so the DO remains eligible for hibernation when idle).

import {
  computePeerId,
  importEcdsaPublicKeySpki,
  verifyTranscript,
} from "./crypto-e2ee.mjs";
import { TranscriptLayouts, base64urlDecode } from "./transcript.mjs";

const RATE_WINDOW_MS = 600_000; // 10 minutes
const MAX_ATTEMPTS_PER_WINDOW = 5;

export class RoomDurableObjectCore {
  constructor({ nowFn = () => Date.now() } = {}) {
    this.nowFn = nowFn;
    // Simulates DO SQLite tables (`room_meta`, `rate_limits`)
    this.roomMeta = null; // { roomId, hostPeerId, hostPubSpkiB64, pairingOpen }
    this.rateLimits = new Map(); // clientKey -> number[] timestamps
    // Simulates hibernatable WebSockets with serialized attachments
    this.hostSocket = null;
    this.viewerSockets = new Map(); // socketId -> socketAdapter
  }

  acceptHibernatableSocket(socketAdapter, { role, clientIp = "0.0.0.0", socketId }) {
    socketAdapter.attachment = { role, clientIp, socketId, authenticated: false };
    if (role === "host") {
      if (this.hostSocket && this.hostSocket !== socketAdapter) {
        this.hostSocket.close(1000, "Replaced by newer host connection");
      }
      this.hostSocket = socketAdapter;
    } else if (role === "viewer") {
      this.viewerSockets.set(socketId, socketAdapter);
    } else {
      socketAdapter.sendJson({ type: "error", code: "E_PROTO_VERSION", message: "Invalid role" });
      socketAdapter.close(1008, "Invalid role");
    }
  }

  onSocketClose(socketAdapter) {
    const att = socketAdapter.attachment;
    if (!att) return;
    if (att.role === "host" && this.hostSocket === socketAdapter) {
      this.hostSocket = null;
      for (const vs of this.viewerSockets.values()) {
        vs.sendJson({ type: "error", code: "E_HOST_STOPPED", message: "Host disconnected" });
      }
    } else if (att.role === "viewer") {
      this.viewerSockets.delete(att.socketId);
      if (this.hostSocket) {
        this.hostSocket.sendJson({
          type: "viewer_disconnected",
          v: 1,
          viewer_socket_id: att.socketId,
        });
      }
    }
  }

  async onSocketMessage(socketAdapter, rawMessage) {
    const now = this.nowFn();
    const att = socketAdapter.attachment;
    if (!att) return;

    // Binary frames = E2EE encrypted relay envelopes (`AAD || Ciphertext || GCM_Tag`).
    // Forwarded blindly between authenticated Host and active Viewer without inspection.
    if (rawMessage instanceof Uint8Array) {
      if (rawMessage.byteLength > 524288) {
        socketAdapter.sendJson({ type: "error", code: "E_PAYLOAD_TOO_LARGE", message: "Exceeds 512 KiB" });
        return;
      }
      if (att.role === "host") {
        if (!att.authenticated || !att.activeViewerSocketId) return;
        const target = this.viewerSockets.get(att.activeViewerSocketId);
        if (target) target.sendBinary(rawMessage);
      } else if (att.role === "viewer") {
        if (!this.hostSocket || this.hostSocket.attachment?.activeViewerSocketId !== att.socketId) {
          socketAdapter.sendJson({ type: "error", code: "E_UNPAIRED_PEER", message: "No approved session" });
          return;
        }
        this.hostSocket.sendBinary(rawMessage);
      }
      return;
    }

    let msg;
    try {
      msg = typeof rawMessage === "string" ? JSON.parse(rawMessage) : rawMessage;
    } catch {
      socketAdapter.sendJson({ type: "error", code: "E_PROTO_VERSION", message: "Invalid JSON" });
      return;
    }

    if (msg.v !== 1) {
      socketAdapter.sendJson({ type: "error", v: 1, code: "E_PROTO_VERSION", message: "Unsupported v" });
      return;
    }

    if (att.role === "host") {
      await this._handleHostJson(socketAdapter, msg, now);
    } else {
      await this._handleViewerJson(socketAdapter, msg, now);
    }
  }

  async _handleHostJson(hostSock, msg, now) {
    if (msg.type === "host_register") {
      let spkiBytes, sigBytes;
      try {
        spkiBytes = base64urlDecode(msg.host_pub_spki);
        sigBytes = base64urlDecode(msg.sig);
      } catch {
        hostSock.sendJson({ type: "error", code: "E_SIG_INVALID", message: "Malformed key/sig" });
        return;
      }

      const peerId = await computePeerId(spkiBytes);
      if (this.roomMeta && this.roomMeta.hostPeerId !== peerId) {
        hostSock.sendJson({ type: "error", code: "E_SIG_INVALID", message: "Room owned by different host key" });
        return;
      }

      if (Math.abs(now - Number(msg.ts_ms)) > 120_000) {
        hostSock.sendJson({ type: "error", code: "E_CHALLENGE_EXPIRED", message: "Clock skew too large" });
        return;
      }

      const pubKey = await importEcdsaPublicKeySpki(spkiBytes);
      const transcript = TranscriptLayouts.hostRegister({
        v: 1,
        roomId: msg.room_id,
        hostPubSpki: spkiBytes,
        pairingOpen: Boolean(msg.pairing_open),
        tsMs: msg.ts_ms,
      });
      const ok = await verifyTranscript(pubKey, transcript, sigBytes);
      if (!ok) {
        hostSock.sendJson({ type: "error", code: "E_SIG_INVALID", message: "Invalid host_register signature" });
        return;
      }

      this.roomMeta = {
        roomId: msg.room_id,
        hostPeerId: peerId,
        hostPubSpkiB64: msg.host_pub_spki,
        pairingOpen: Boolean(msg.pairing_open),
      };
      hostSock.attachment.authenticated = true;
      hostSock.sendJson({ type: "host_registered", v: 1, room_id: msg.room_id });
      return;
    }

    if (!hostSock.attachment.authenticated) {
      hostSock.sendJson({ type: "error", code: "E_SIG_INVALID", message: "Host not registered" });
      return;
    }

    // Forward host signaling message to targeted viewer socket
    const targetViewer = this.viewerSockets.get(msg.to_viewer_socket_id);
    if (!targetViewer) return;

    if (msg.type === "session_approved") {
      hostSock.attachment.activeViewerSocketId = msg.to_viewer_socket_id;
    } else if (msg.type === "session_end" || msg.type === "error") {
      if (hostSock.attachment.activeViewerSocketId === msg.to_viewer_socket_id) {
        hostSock.attachment.activeViewerSocketId = null;
      }
    }

    const forwarded = { ...msg };
    delete forwarded.to_viewer_socket_id;
    targetViewer.sendJson(forwarded);
  }

  async _handleViewerJson(viewerSock, msg, now) {
    const att = viewerSock.attachment;
    if (!this.hostSocket || !this.hostSocket.attachment?.authenticated || !this.roomMeta) {
      viewerSock.sendJson({ type: "error", code: "E_HOST_STOPPED", message: "Host is offline" });
      return;
    }

    if (msg.type === "viewer_hello") {
      const rateCheck = this._checkRateLimit(att.clientIp, now);
      if (!rateCheck.allowed) {
        viewerSock.sendJson({
          type: "error",
          code: "E_RATE_LIMITED",
          message: "Too many connection attempts",
          retry_after_ms: rateCheck.retryAfterMs,
        });
        return;
      }
      if (msg.mode === "pair" && !this.roomMeta.pairingOpen) {
        viewerSock.sendJson({
          type: "error",
          code: "E_PAIRING_CLOSED",
          message: "Host is not in pairing mode",
        });
        return;
      }
    }

    this.hostSocket.sendJson({
      ...msg,
      from_viewer_socket_id: att.socketId,
    });
  }

  _checkRateLimit(clientKey, now) {
    const prev = (this.rateLimits.get(clientKey) || []).filter((t) => now - t < RATE_WINDOW_MS);
    if (prev.length >= MAX_ATTEMPTS_PER_WINDOW) {
      const oldest = prev[0];
      return { allowed: false, retryAfterMs: RATE_WINDOW_MS - (now - oldest) };
    }
    prev.push(now);
    this.rateLimits.set(clientKey, prev);
    return { allowed: true, retryAfterMs: 0 };
  }
}
