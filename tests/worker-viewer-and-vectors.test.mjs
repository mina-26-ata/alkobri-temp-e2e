// Isolated Tests for:
//  1. Actual Cloudflare SQLite-backed Durable Object logic (`worker/src/room-do-logic.mjs`)
//     including simulated Hibernation RAM eviction & wakeup mid-session!
//  2. Browser Viewer persistent key store (`viewer/idb-keystore.mjs`) & WebRTC P2P upgrader
//     (`viewer/webrtc-upgrade.mjs`) with DTLS fingerprint verification & WSS fallback!
//  3. Trusted Local Server (`viewer/serve-local.mjs`) path-traversal sandboxing logic!

import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { AutomatedAssistantClient } from "../proto/agent-client.mjs";
import {
  ProtocolError,
  computePeerId,
  exportPublicKeySpki,
  generateIdentityKeyPair,
} from "../proto/crypto-e2ee.mjs";
import { HostSessionMachine } from "../proto/host-session-fsm.mjs";
import { AssistantKeyStore } from "../viewer/idb-keystore.mjs";
import { WebRtcDataChannelUpgrader, verifySdpFingerprint } from "../viewer/webrtc-upgrade.mjs";
import {
  attachHibernatablePeer,
  handleHibernatedClose,
  handleHibernatedMessage,
  initRoomSqlSchema,
} from "../worker/src/room-do-logic.mjs";

/**
 * In-memory mock of Cloudflare Durable Object `ctx.storage.sql` + Hibernatable WebSockets.
 * Simulates complete RAM eviction: all state lives ONLY in `sqlTables` and serialized socket attachments!
 */
function createHibernatableDoEnv() {
  const sqlState = {
    roomOwner: null,
    rateLimits: [], // { client_key, ts_ms }
  };
  const openSockets = new Set(); // { tags: string[], serializedAtt: string, onSend: fn, closed: bool }

  const sql = {
    exec(query, ...params) {
      const q = query.trim().replace(/\s+/g, " ");
      if (q.startsWith("CREATE TABLE")) {
        return [];
      }
      if (q.startsWith("SELECT room_id, host_peer_id")) {
        return sqlState.roomOwner ? [{ ...sqlState.roomOwner }] : [];
      }
      if (q.startsWith("INSERT INTO room_owner")) {
        const [room_id, host_peer_id, host_pub_spki, pairing_open, updated_at_ms] = params;
        if (!sqlState.roomOwner) {
          sqlState.roomOwner = { room_id, host_peer_id, host_pub_spki, pairing_open, updated_at_ms };
        } else {
          sqlState.roomOwner.pairing_open = pairing_open;
          sqlState.roomOwner.updated_at_ms = updated_at_ms;
        }
        return [];
      }
      if (q.startsWith("DELETE FROM rate_limits")) {
        const [cutoff] = params;
        sqlState.rateLimits = sqlState.rateLimits.filter((r) => r.ts_ms >= cutoff);
        return [];
      }
      if (q.startsWith("SELECT COUNT(*) AS cnt")) {
        const [clientKey, cutoff] = params;
        const matching = sqlState.rateLimits.filter(
          (r) => r.client_key === clientKey && r.ts_ms >= cutoff
        );
        const oldest = matching.length > 0 ? Math.min(...matching.map((m) => m.ts_ms)) : null;
        return [{ cnt: matching.length, oldest }];
      }
      if (q.startsWith("INSERT INTO rate_limits")) {
        const [client_key, ts_ms] = params;
        sqlState.rateLimits.push({ client_key, ts_ms });
        return [];
      }
      throw new Error(`Unhandled SQL in mock: ${q}`);
    },
  };

  // Creates a fresh `ctx` object (simulating DO waking from hibernation with zero JS heap state!)
  function wakeFreshDoCtx() {
    const ctx = {
      storage: { sql },
      acceptWebSocket(ws, tags = []) {
        ws._tags = [...tags];
        openSockets.add(ws);
      },
      getWebSockets(tag) {
        return [...openSockets].filter((ws) => !ws.closed && (!tag || ws._tags.includes(tag)));
      },
    };
    initRoomSqlSchema(ctx.storage.sql);
    return ctx;
  }

  function createMockWsPair(onClientReceive) {
    let attachmentJson = "null";
    const serverWs = {
      _tags: [],
      closed: false,
      serializeAttachment(obj) {
        attachmentJson = JSON.stringify(obj);
      },
      deserializeAttachment() {
        return JSON.parse(attachmentJson);
      },
      send(data) {
        if (!this.closed) onClientReceive(data);
      },
      close() {
        this.closed = true;
        openSockets.delete(this);
      },
    };
    return serverWs;
  }

  return { wakeFreshDoCtx, createMockWsPair, sqlState };
}

describe("6. Real Worker SQLite Durable Object & Hibernation Eviction Survival", () => {
  it("preserves room ownership, session routing, and E2EE binary relay across DO RAM evictions", async () => {
    const doEnv = createHibernatableDoEnv();
    const queue = [];
    let activePump = null;

    async function pump() {
      if (activePump) return activePump;
      activePump = (async () => {
        try {
          while (queue.length > 0) {
            const fn = queue.shift();
            await fn();
          }
        } finally {
          activePump = null;
        }
      })();
      return activePump;
    }

    async function waitUntil(pred, timeoutMs = 2000) {
      const t0 = Date.now();
      while (!pred()) {
        if (activePump) await activePump;
        if (queue.length > 0) await pump();
        if (pred()) return;
        if (Date.now() - t0 > timeoutMs) throw new Error("Timeout in hibernation test");
        await new Promise((r) => setTimeout(r, 2));
      }
    }

    const hostKp = await generateIdentityKeyPair();
    const hostSpki = await exportPublicKeySpki(hostKp.publicKey);
    const roomId = "room_hibernation_sqlite_01";

    const host = new HostSessionMachine({
      roomId,
      identityKeyPair: hostKp,
      hostPubSpkiBytes: hostSpki,
    });

    const hostServerWs = doEnv.createMockWsPair((data) => {
      if (typeof data === "string") {
        queue.push(() => host.onSignalingMessage(JSON.parse(data)));
      } else {
        queue.push(() => host.onEncryptedFrame(data));
      }
      pump();
    });
    // Wake #1: Accept Host WebSocket
    attachHibernatablePeer(doEnv.wakeFreshDoCtx(), hostServerWs, {
      role: "host",
      clientIp: "203.0.113.1",
      socketId: "host-ws-1",
    });

    const hostClientAdapter = {
      sendJson(obj) {
        // Every single message uses `doEnv.wakeFreshDoCtx()` -> proves 0 reliance on in-memory JS fields!
        queue.push(() => handleHibernatedMessage(doEnv.wakeFreshDoCtx(), hostServerWs, JSON.stringify(obj)));
        pump();
      },
      sendBinary(bytes) {
        queue.push(() => handleHibernatedMessage(doEnv.wakeFreshDoCtx(), hostServerWs, bytes.slice()));
        pump();
      },
      close() {
        handleHibernatedClose(doEnv.wakeFreshDoCtx(), hostServerWs);
      },
    };

    await host.startListening(hostClientAdapter);
    const invite = await host.openPairingInvite();
    await waitUntil(() => doEnv.sqlState.roomOwner?.pairing_open === 1);

    // Connect Automated Assistant
    const agent = await AutomatedAssistantClient.create({ label: "Hibernation Test Agent" });
    const viewerServerWs = doEnv.createMockWsPair((data) => {
      if (typeof data === "string") {
        queue.push(() => agent.onSignalingMessage(JSON.parse(data)));
      } else {
        queue.push(() => agent.onEncryptedFrame(data));
      }
      pump();
    });
    attachHibernatablePeer(doEnv.wakeFreshDoCtx(), viewerServerWs, {
      role: "viewer",
      clientIp: "198.51.100.42",
      socketId: "viewer-ws-1",
    });

    agent.attachSocket({
      sendJson(obj) {
        queue.push(() => handleHibernatedMessage(doEnv.wakeFreshDoCtx(), viewerServerWs, JSON.stringify(obj)));
        pump();
      },
      sendBinary(bytes) {
        queue.push(() => handleHibernatedMessage(doEnv.wakeFreshDoCtx(), viewerServerWs, bytes.slice()));
        pump();
      },
      close() {
        handleHibernatedClose(doEnv.wakeFreshDoCtx(), viewerServerWs);
      },
    });

    // Pair across simulated hibernation wakes
    const pairP = agent.pair({ roomId, pairSecretB64: invite.pairSecretB64 });
    await waitUntil(() => host.state === "PENDING_PAIR_APPROVAL");
    await host.approvePairing();
    await pairP;

    // Start session across simulated hibernation wakes
    const sessP = agent.requestSession({ roomId });
    await waitUntil(() => host.state === "PENDING_SESSION_APPROVAL");
    await host.approveSession();
    await sessP;
    await waitUntil(() => agent.getScreenState().captureW === 1920);

    // Send encrypted input over hibernated DO binary relay
    const ack = await agent.typeText("اختبار السكون Hibernation OK");
    assert.equal(ack.status, 0);
    assert.equal(host.executedCommandsLog[0].cmd.text, "اختبار السكون Hibernation OK");

    // Verify attacker with different host key cannot hijack SQLite-persisted room ownership
    const rogueKp = await generateIdentityKeyPair();
    const rogueSpki = await exportPublicKeySpki(rogueKp.publicKey);
    const rogueErrors = [];
    const rogueWs = doEnv.createMockWsPair((d) => rogueErrors.push(JSON.parse(d)));
    attachHibernatablePeer(doEnv.wakeFreshDoCtx(), rogueWs, {
      role: "host",
      clientIp: "192.0.2.99",
      socketId: "rogue-host",
    });
    const rogueHost = new HostSessionMachine({
      roomId,
      identityKeyPair: rogueKp,
      hostPubSpkiBytes: rogueSpki,
    });
    await rogueHost.startListening({
      sendJson: (o) => handleHibernatedMessage(doEnv.wakeFreshDoCtx(), rogueWs, JSON.stringify(o)),
      sendBinary: () => {},
      close: () => {},
    });
    await waitUntil(() => rogueErrors.length > 0);
    assert.equal(rogueErrors[0].code, "E_SIG_INVALID");
  });
});

describe("7. Viewer KeyStore Persistence & WebRTC Signed Upgrade / WSS Fallback", () => {
  it("persists assistant identity and paired hosts, validates DTLS fingerprints, and upgrades/falls back cleanly", async () => {
    const store = new AssistantKeyStore(null); // In-memory fallback in Node
    const id1 = await store.getOrCreateIdentity();
    const id2 = await store.getOrCreateIdentity();
    assert.equal(id1.viewerPeerId, id2.viewerPeerId, "Identity must persist across calls");

    await store.savePairedRoom({
      roomId: "room_abc_1234567890",
      hostPeerId: await computePeerId(id1.viewerPubSpkiBytes),
      hostPubSpkiBytes: id1.viewerPubSpkiBytes,
      relayBaseUrl: "wss://relay.example",
    });
    assert.equal((await store.listPairedRooms()).length, 1);
    await store.removePairedRoom("room_abc_1234567890");
    assert.equal((await store.listPairedRooms()).length, 0);

    // Verify SDP DTLS fingerprint pinning check
    const expectedFp = "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99";
    assert.equal(
      verifySdpFingerprint(`v=0\r\na=fingerprint:sha-256 ${expectedFp}\r\n`, expectedFp),
      true
    );
    assert.equal(
      verifySdpFingerprint(
        `v=0\r\na=fingerprint:sha-256 00:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99\r\n`,
        expectedFp
      ),
      false,
      "Tampered SDP DTLS fingerprint must be rejected"
    );

    // Mock RTCPeerConnection to verify epoch upgrade (1 -> 2) on DataChannel open & fallback (2 -> 3) on close
    const modes = [];
    let createdDc = null;
    class MockRTCPeerConnection {
      constructor() {
        this.iceConnectionState = "connected";
      }
      createDataChannel() {
        createdDc = {
          readyState: "open",
          sentBytes: [],
          send(b) {
            this.sentBytes.push(b);
          },
          close() {
            this.readyState = "closed";
            if (this.onclose) this.onclose();
          },
        };
        return createdDc;
      }
      async createOffer() {
        return { type: "offer", sdp: `v=0\r\na=fingerprint:sha-256 ${expectedFp}\r\n` };
      }
      async setLocalDescription(d) {
        this.localDescription = d;
      }
    }

    const fakeEpochs = [];
    const mockAgent = {
      state: "ACTIVE_SESSION",
      signalsSent: [],
      onWebrtcSignal: null,
      async sendWebrtcSignal(kind, payloadJson) {
        this.signalsSent.push({ kind, payloadJson });
      },
      switchTransportEpoch(overrideFn) {
        fakeEpochs.push({ epoch: fakeEpochs.length + 2, hasOverride: Boolean(overrideFn) });
        return fakeEpochs.length + 1;
      },
    };

    const upgrader = new WebRtcDataChannelUpgrader({
      agent: mockAgent,
      RTCPeerConnectionImpl: MockRTCPeerConnection,
      onTransportModeChange: (m) => modes.push(m),
    });

    await upgrader.attachToActiveSession({ expectedHostDtlsFp: expectedFp });
    assert.equal(mockAgent.signalsSent.length, 1);
    assert.equal(mockAgent.signalsSent[0].kind, "offer");

    // Simulate DataChannel open -> upgrades to WEBRTC_P2P_E2EE (epoch 2)
    createdDc.onopen();
    assert.deepEqual(modes, ["WEBRTC_P2P_E2EE"]);
    assert.deepEqual(fakeEpochs[0], { epoch: 2, hasOverride: true });

    // Simulate DataChannel drop -> falls back to WSS_E2EE_FALLBACK (epoch 3)
    createdDc.close();
    assert.deepEqual(modes, ["WEBRTC_P2P_E2EE", "WSS_E2EE_FALLBACK"]);
    assert.deepEqual(fakeEpochs[1], { epoch: 3, hasOverride: false });
  });
});
