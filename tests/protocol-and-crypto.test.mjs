// Isolated In-Memory Protocol, Cryptography, Path-Switch, SendInput Rollback & Autonomous Agent Tests
// Runs 100% in memory via Node built-in `node:test` and `crypto.subtle`:
// - ZERO network sockets or ports opened
// - ZERO child processes spawned
// - ZERO Win32 API calls
// - ZERO external packages or downloads

import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { AutomatedAssistantClient } from "../proto/agent-client.mjs";
import {
  ProtocolError,
  SessionCipherEndpoint,
  computePeerId,
  computeSas6Digits,
  deriveSessionKeys,
  exportPublicKeySpki,
  generateEphemeralEcdhKeyPair,
  generateIdentityKeyPair,
  randomBytes,
  signTranscript,
  verifyTranscript,
} from "../proto/crypto-e2ee.mjs";
import { HostSessionMachine } from "../proto/host-session-fsm.mjs";
import { RoomDurableObjectCore } from "../proto/relay-do-core.mjs";
import {
  InputGuardCompanion,
  KEYEVENTF,
  MOUSEEVENTF,
  SharedInputLedger,
  buildKeyChordEvents,
  executeSendInputChecked,
} from "../proto/sendinput-guard-sim.mjs";
import {
  TranscriptLayouts,
  base64urlDecode,
  base64urlEncode,
  buildSigningTranscript,
  utf8Bytes,
} from "../proto/transcript.mjs";
import {
  INPUT_ACK_STATUS,
  chunkTilesToPackets,
  decodeFrameTilesChunk,
  decodeScreenMeta,
  encodeScreenMeta,
  mapCanvasPointToCapturePixel,
  mapCapturePixelToWin32Absolute,
  validateAtomicInputCommand,
} from "../proto/wire-frames.mjs";

/**
 * Pure in-memory harness wiring HostSessionMachine <-> RoomDurableObjectCore <-> AutomatedAssistantClient
 * with zero OS sockets, plus wiretap hooks to inspect every relayed byte.
 */
function createInMemoryRelayHarness({ nowFn = () => Date.now(), clientIp = "198.51.100.7" } = {}) {
  const relay = new RoomDurableObjectCore({ nowFn });
  const wiretap = {
    jsonMessages: [],
    binaryPackets: [],
  };
  const queue = [];
  let activePumpPromise = null;
  async function pump() {
    if (activePumpPromise) return activePumpPromise;
    activePumpPromise = (async () => {
      try {
        while (queue.length > 0) {
          const task = queue.shift();
          await task();
        }
      } finally {
        activePumpPromise = null;
      }
    })();
    return activePumpPromise;
  }

  async function drain() {
    while (activePumpPromise || queue.length > 0) {
      if (activePumpPromise) await activePumpPromise;
      if (queue.length > 0) await pump();
      await new Promise((r) => setImmediate(r));
    }
  }

  function createHostAdapter(hostMachine) {
    const sock = {
      attachment: null,
      sendJson(msg) {
        wiretap.jsonMessages.push({ dir: "DO->HOST", msg: structuredClone(msg) });
        queue.push(() => hostMachine.onSignalingMessage(msg));
        pump();
      },
      sendBinary(bytes) {
        const copy = bytes.slice();
        wiretap.binaryPackets.push({ dir: "DO->HOST", bytes: copy });
        queue.push(() => hostMachine.onEncryptedFrame(copy));
        pump();
      },
      close() {},
    };
    const hostSide = {
      sendJson(msg) {
        wiretap.jsonMessages.push({ dir: "HOST->DO", msg: structuredClone(msg) });
        queue.push(() => relay.onSocketMessage(sock, JSON.stringify(msg)));
        pump();
      },
      sendBinary(bytes) {
        const copy = bytes.slice();
        wiretap.binaryPackets.push({ dir: "HOST->DO", bytes: copy });
        queue.push(() => relay.onSocketMessage(sock, copy));
        pump();
      },
      close() {
        relay.onSocketClose(sock);
      },
    };
    relay.acceptHibernatableSocket(sock, { role: "host", clientIp: "203.0.113.10", socketId: "host-1" });
    return hostSide;
  }

  let viewerCounter = 0;
  function connectViewerAdapter(agentClient, ipOverride = clientIp) {
    const socketId = `viewer-${++viewerCounter}`;
    const sock = {
      attachment: null,
      sendJson(msg) {
        wiretap.jsonMessages.push({ dir: "DO->VIEWER", msg: structuredClone(msg) });
        queue.push(() => agentClient.onSignalingMessage(msg));
        pump();
      },
      sendBinary(bytes) {
        const copy = bytes.slice();
        wiretap.binaryPackets.push({ dir: "DO->VIEWER", bytes: copy });
        queue.push(() => agentClient.onEncryptedFrame(copy));
        pump();
      },
      close() {},
    };
    const viewerSide = {
      sendJson(msg) {
        wiretap.jsonMessages.push({ dir: "VIEWER->DO", msg: structuredClone(msg) });
        queue.push(() => relay.onSocketMessage(sock, JSON.stringify(msg)));
        pump();
      },
      sendBinary(bytes) {
        const copy = bytes.slice();
        wiretap.binaryPackets.push({ dir: "VIEWER->DO", bytes: copy });
        queue.push(() => relay.onSocketMessage(sock, copy));
        pump();
      },
      disconnectFromNetwork() {
        relay.onSocketClose(sock);
      },
      close() {
        relay.onSocketClose(sock);
      },
    };
    relay.acceptHibernatableSocket(sock, { role: "viewer", clientIp: ipOverride, socketId });
    agentClient.attachSocket(viewerSide);
    return { viewerSide, flush: pump };
  }

  async function waitUntil(predicate, timeoutMs = 2000) {
    const start = Date.now();
    while (!predicate()) {
      await drain();
      if (predicate()) return;
      if (Date.now() - start > timeoutMs) {
        throw new Error("Timed out waiting for protocol condition");
      }
      await new Promise((r) => setTimeout(r, 2));
    }
  }

  return { relay, wiretap, createHostAdapter, connectViewerAdapter, flush: pump, drain, waitUntil };
}

async function flushMicrotasks(rounds = 8) {
  for (let i = 0; i < rounds; i++) {
    await new Promise((r) => setImmediate(r));
  }
}

describe("1. Canonical Byte Signing Transcripts & Delimiter-Collision Immunity", () => {
  it("prevents delimiter-collision attacks across adjacent variable-length fields", async () => {
    const kp = await generateIdentityKeyPair();
    const t1 = buildSigningTranscript("test_msg", [utf8Bytes("room|A"), utf8Bytes("B")]);
    const t2 = buildSigningTranscript("test_msg", [utf8Bytes("room"), utf8Bytes("A|B")]);
    assert.notDeepEqual(t1, t2, "Length-prefixed transcripts must differ for shifted boundaries");

    const sig1 = await signTranscript(kp.privateKey, t1);
    assert.equal(sig1.byteLength, 64, "IEEE P1363 signature must be 64 bytes");
    assert.equal(await verifyTranscript(kp.publicKey, t1, sig1), true);
    assert.equal(await verifyTranscript(kp.publicKey, t2, sig1), false);
  });

  it("produces deterministic layouts for all 8 protocol message types and rejects 1-bit tamper", async () => {
    const hostKp = await generateIdentityKeyPair();
    const viewerKp = await generateIdentityKeyPair();
    const hostSpki = await exportPublicKeySpki(hostKp.publicKey);
    const viewerSpki = await exportPublicKeySpki(viewerKp.publicKey);
    const ephemA = await exportPublicKeySpki((await generateEphemeralEcdhKeyPair()).publicKey);
    const ephemB = await exportPublicKeySpki((await generateEphemeralEcdhKeyPair()).publicKey);
    const nonceH = randomBytes(16);
    const nonceV = randomBytes(16);
    const fakeHmac = randomBytes(32);

    const transcripts = [
      TranscriptLayouts.hostRegister({ roomId: "room_12345678901234567", hostPubSpki: hostSpki, pairingOpen: true, tsMs: 1700000000000 }),
      TranscriptLayouts.hostChallenge({ roomId: "room_12345678901234567", challengeId: "ch1", nonceH, hostPubSpki: hostSpki, viewerPubSpki: viewerSpki, expiresAtMs: 1700000030000 }),
      TranscriptLayouts.pairRequest({ roomId: "room_12345678901234567", challengeId: "ch1", nonceH, nonceV, hostPubSpki: hostSpki, viewerPubSpki: viewerSpki, viewerLabel: "Agent", pairTokenHmac: fakeHmac }),
      TranscriptLayouts.pairConfirm({ roomId: "room_12345678901234567", challengeId: "ch1", hostPubSpki: hostSpki, viewerPubSpki: viewerSpki, sas6Digits: "042918" }),
      TranscriptLayouts.sessionRequest({ roomId: "room_12345678901234567", challengeId: "ch2", nonceH, nonceV, hostPubSpki: hostSpki, viewerPubSpki: viewerSpki, viewerEphemEcdhSpki: ephemA }),
      TranscriptLayouts.sessionApproved({ roomId: "room_12345678901234567", sessionId: "sid1", challengeId: "ch2", nonceH, nonceV, hostPubSpki: hostSpki, viewerPubSpki: viewerSpki, viewerEphemEcdhSpki: ephemA, hostEphemEcdhSpki: ephemB, dtlsFpSha256: "AA:BB" }),
      TranscriptLayouts.webrtcSignal({ sessionId: "sid1", signalSeq: 1, kind: "offer", payloadJson: '{"sdp":"v=0"}' }),
      TranscriptLayouts.sessionEnd({ sessionId: "sid1", reasonCode: "E_HOST_STOPPED", tsMs: 1700000090000 }),
    ];

    for (const tr of transcripts) {
      const sig = await signTranscript(hostKp.privateKey, tr);
      assert.equal(await verifyTranscript(hostKp.publicKey, tr, sig), true);

      // Flip 1 bit in transcript -> must fail verification
      const tamperedTr = tr.slice();
      tamperedTr[tamperedTr.length - 1] ^= 0x01;
      assert.equal(await verifyTranscript(hostKp.publicKey, tamperedTr, sig), false);

      // Base64url round-trip without '=' padding
      const b64 = base64urlEncode(sig);
      assert.equal(b64.includes("="), false);
      assert.deepEqual(base64urlDecode(b64), sig);
    }
  });
});

describe("2. E2EE Key Schedule, Nonce Continuity & Path-Switch Epoch Fencing", () => {
  async function createLinkedCiphers() {
    const hostEphem = await generateEphemeralEcdhKeyPair();
    const viewerEphem = await generateEphemeralEcdhKeyPair();
    const hostEphemSpki = await exportPublicKeySpki(hostEphem.publicKey);
    const viewerEphemSpki = await exportPublicKeySpki(viewerEphem.publicKey);
    const nonceH = randomBytes(16);
    const nonceV = randomBytes(16);
    const sessionId = "sess_path_switch_test";

    const hostKeys = await deriveSessionKeys({
      myEphemPrivateKey: hostEphem.privateKey,
      peerEphemPublicSpki: viewerEphemSpki,
      nonceH,
      nonceV,
      sessionId,
    });
    const viewerKeys = await deriveSessionKeys({
      myEphemPrivateKey: viewerEphem.privateKey,
      peerEphemPublicSpki: hostEphemSpki,
      nonceH,
      nonceV,
      sessionId,
    });

    return {
      hostCipher: new SessionCipherEndpoint({ role: "host", keys: hostKeys }),
      viewerCipher: new SessionCipherEndpoint({ role: "viewer", keys: viewerKeys }),
    };
  }

  it("sliding replay window accepts a late packet once, rejects duplicates and very old packets", async () => {
    const { hostCipher, viewerCipher } = await createLinkedCiphers();
    const pkts = [];
    for (let i = 0; i < 80; i += 1) pkts.push(await hostCipher.seal(utf8Bytes("p" + i)));
    // 0 then 2 then 1 (late): all accepted once
    await viewerCipher.open(pkts[0]);
    await viewerCipher.open(pkts[2]);
    const late = await viewerCipher.open(pkts[1]);
    assert.equal(late.seq, 1n);
    // duplicate of the late one and of the max are replays
    for (const dup of [pkts[1], pkts[2], pkts[0]]) {
      await assert.rejects(
        () => viewerCipher.open(dup),
        (err) => err instanceof ProtocolError && err.code === "E_REPLAY_DETECTED"
      );
    }
    // jump far ahead: packets 64+ behind are too old
    await viewerCipher.open(pkts[79]);
    await assert.rejects(
      () => viewerCipher.open(pkts[3]),
      (err) => err instanceof ProtocolError && err.code === "E_REPLAY_DETECTED"
    );
    // 20 is within the 64 window behind 79 and was never seen: accepted
    const ok = await viewerCipher.open(pkts[20]);
    assert.equal(ok.seq, 20n);
    await assert.rejects(
      () => viewerCipher.open(pkts[20]),
      (err) => err instanceof ProtocolError && err.code === "E_REPLAY_DETECTED"
    );
  });

  it("never resets txSeq across WSS -> WebRTC -> WSS switches and fences retired epochs", async () => {
    const { hostCipher, viewerCipher } = await createLinkedCiphers();

    // Epoch 1 (initial WSS relay): seq 0, 1, 2
    const pkt0 = await hostCipher.seal(utf8Bytes("frame-0"));
    const pkt1_delayedOnEpoch1 = await hostCipher.seal(utf8Bytes("frame-1-delayed-straggler"));
    const pkt2_lostOnEpoch1 = await hostCipher.seal(utf8Bytes("frame-2-dropped"));

    const res0 = await viewerCipher.open(pkt0);
    assert.equal(res0.epoch, 1);
    assert.equal(res0.seq, 0n);
    assert.equal(res0.epochAdvanced, false);

    // Switch Host from WSS (epoch 1) to WebRTC DataChannel (epoch 2)
    const newEpoch = hostCipher.advanceTxEpoch();
    assert.equal(newEpoch, 2);
    assert.equal(hostCipher.txSeq, 3n, "txSeq MUST NOT reset to 0 on transport switch");

    const pkt3_onWebRtc = await hostCipher.seal(utf8Bytes("frame-3-webrtc"));
    const res3 = await viewerCipher.open(pkt3_onWebRtc);
    assert.equal(res3.epoch, 2);
    assert.equal(res3.seq, 3n);
    assert.equal(res3.epochAdvanced, true);
    assert.equal(res3.seqGap, true, "Receiver must detect dropped packets 1..2 across path switch");

    // Delayed straggler from retired Epoch 1 arrives late -> MUST be rejected with E_STALE_EPOCH
    await assert.rejects(
      () => viewerCipher.open(pkt1_delayedOnEpoch1),
      (err) => err instanceof ProtocolError && err.code === "E_STALE_EPOCH"
    );
    await assert.rejects(
      () => viewerCipher.open(pkt2_lostOnEpoch1),
      (err) => err instanceof ProtocolError && err.code === "E_STALE_EPOCH"
    );

    // Replay of pkt3_onWebRtc -> MUST be rejected with E_REPLAY_DETECTED
    await assert.rejects(
      () => viewerCipher.open(pkt3_onWebRtc),
      (err) => err instanceof ProtocolError && err.code === "E_REPLAY_DETECTED"
    );

    // Unauthenticated forged packet claiming epoch=99, seq=5000 -> MUST fail GCM auth WITHOUT advancing rxCurrentEpoch/rxMaxSeq!
    const forged = pkt3_onWebRtc.slice();
    const dv = new DataView(forged.buffer, forged.byteOffset, forged.byteLength);
    dv.setUint32(2, 99, false);
    dv.setBigUint64(6, 5000n, false);
    await assert.rejects(
      () => viewerCipher.open(forged),
      (err) => err instanceof ProtocolError && err.code === "E_SIG_INVALID"
    );
    assert.equal(viewerCipher.rxCurrentEpoch, 2, "Forged packet must not poison rxCurrentEpoch");
    assert.equal(viewerCipher.rxMaxSeq, 3n, "Forged packet must not poison rxMaxSeq");

    // Fallback switch back to WSS (epoch 3) continues cleanly at seq=4
    hostCipher.advanceTxEpoch();
    const pkt4_fallback = await hostCipher.seal(utf8Bytes("frame-4-wss-fallback"));
    const res4 = await viewerCipher.open(pkt4_fallback);
    assert.equal(res4.epoch, 3);
    assert.equal(res4.seq, 4n);
    assert.equal(res4.seqGap, false);
  });
});

describe("3. SendInput Return-Value Inspection, Partial-Execution Rollback & Guard Boundaries", () => {
  it("handles full success (inserted == expected) and UIPI block (inserted == 0) cleanly", () => {
    const ledger = new SharedInputLedger();
    const chord = buildKeyChordEvents({ mods: ["win"], key: "KeyE" }); // 4 events: LWIN_DOWN(EXT), E_DOWN, E_UP, LWIN_UP(EXT)
    assert.equal(chord.length, 4);
    assert.equal((chord[0].dwFlags & KEYEVENTF.EXTENDEDKEY) !== 0, true, "VK_LWIN down must have EXTENDEDKEY");
    assert.equal((chord[3].dwFlags & KEYEVENTF.EXTENDEDKEY) !== 0, true, "VK_LWIN up must have EXTENDEDKEY");

    const okRes = executeSendInputChecked({
      events: chord,
      sendInputFn: (batch) => batch.length,
      ledger,
    });
    assert.equal(okRes.status, INPUT_ACK_STATUS.OK);
    assert.equal(ledger.size(), 0);

    const uipiRes = executeSendInputChecked({
      events: chord,
      sendInputFn: () => 0,
      checkBlockReasonFn: () => "UIPI",
      ledger,
    });
    assert.equal(uipiRes.status, INPUT_ACK_STATUS.BLOCKED_BY_UIPI);
    assert.equal(ledger.size(), 0);
  });

  it("rolls back unbalanced modifier keys in LIFO order when SendInput executes partially", () => {
    const ledger = new SharedInputLedger();
    const chord = buildKeyChordEvents({ mods: ["win", "shift"], key: "KeyS" }); // 6 events
    const injectedHistory = [];

    let callNum = 0;
    const partialDriver = (batch) => {
      callNum += 1;
      if (callNum === 1) {
        // Simulate partial insertion: only first 2 events (LWIN_DOWN, LSHIFT_DOWN) entered win32k!
        injectedHistory.push(...batch.slice(0, 2));
        return 2;
      }
      // Second call is compensating rollback: accept all
      injectedHistory.push(...batch);
      return batch.length;
    };

    const res = executeSendInputChecked({
      events: chord,
      sendInputFn: partialDriver,
      ledger,
    });

    assert.equal(res.status, INPUT_ACK_STATUS.PARTIAL_ROLLED_BACK);
    assert.equal(res.insertedCount, 2);
    assert.equal(res.expectedCount, 6);
    assert.equal(ledger.size(), 0, "Ledger must be empty once rollback succeeds");

    // Verify exact LIFO rollback order: LSHIFT_UP first, then LWIN_UP (with EXTENDEDKEY preserved!)
    assert.equal(injectedHistory.length, 4);
    assert.equal(injectedHistory[2].wVk, 0xa0); // VK_LSHIFT
    assert.equal((injectedHistory[2].dwFlags & KEYEVENTF.KEYUP) !== 0, true);
    assert.equal(injectedHistory[3].wVk, 0x5b); // VK_LWIN
    assert.equal(
      injectedHistory[3].dwFlags,
      KEYEVENTF.EXTENDEDKEY | KEYEVENTF.KEYUP,
      "VK_LWIN rollback MUST preserve EXTENDEDKEY | KEYUP"
    );
  });

  it("retains pending release in shared ledger if rollback itself is blocked, and models guard limits honestly", () => {
    const ledger = new SharedInputLedger();
    const chord = buildKeyChordEvents({ mods: ["win"], key: "KeyR" }); // 4 events

    let desktopBlocked = false;
    const driver = (batch) => {
      if (!desktopBlocked) {
        // First call injects LWIN_DOWN (1 of 4), then UAC Secure Desktop pops up!
        desktopBlocked = true;
        return 1;
      }
      return 0; // Blocked by Secure Desktop!
    };

    const res = executeSendInputChecked({
      events: chord,
      sendInputFn: driver,
      ledger,
      nowMs: 1000,
    });

    assert.equal(res.status, INPUT_ACK_STATUS.PARTIAL_RELEASE_PENDING);
    assert.equal(ledger.size(), 1, "Unreleased VK_LWIN must stay tracked in shared ledger");

    const guard = new InputGuardCompanion({
      ledger,
      sendInputFn: (batch) => (desktopBlocked ? 0 : batch.length),
    });

    // Limit 1: While Secure Desktop is still active, guard poll tick CANNOT force SendInput (remaining == 1)
    const blockedSweep = guard.onPollTick(1500);
    assert.equal(blockedSweep.released, 0);
    assert.equal(blockedSweep.remaining, 1);

    // Once user returns to normal desktop, next guard poll tick releases VK_LWIN!
    desktopBlocked = false;
    const recoveredSweep = guard.onPollTick(1750);
    assert.equal(recoveredSweep.released, 1);
    assert.equal(recoveredSweep.remaining, 0);

    // Limit 2: Simultaneous kill of BOTH main and guard mid-drag leaves button unreleased (documented boundary)
    ledger.recordPendingRelease(
      "M:LEFT",
      { kind: 0, dwFlags: MOUSEEVENTF.LEFTUP },
      5000
    );
    guard.killGuard(); // Simulates `taskkill /F /IM alkobri.exe` killing guard too
    const deadResult = guard.onParentTerminated();
    assert.equal(deadResult.released, 0);
    assert.equal(ledger.size(), 1, "Confirms documented limit when both processes are killed simultaneously");
  });
});

describe("4. Security Gates: Unauthorized Access, 3-Strike Lock, Rate Limit, Replay, Disconnect & Stop", () => {
  it("enforces pairing lock, rate limits, per-session local approval, and no silent reconnect after drop", async () => {
    let fakeNow = 1_700_000_000_000;
    const harness = createInMemoryRelayHarness({ nowFn: () => fakeNow });

    const hostKp = await generateIdentityKeyPair();
    const hostSpki = await exportPublicKeySpki(hostKp.publicKey);
    const roomId = "room_sec_test_12345678";

    const host = new HostSessionMachine({
      roomId,
      identityKeyPair: hostKp,
      hostPubSpkiBytes: hostSpki,
      nowFn: () => fakeNow,
    });

    // Before startListening: only 1 process, IDLE
    assert.deepEqual(host.getProcessModelState(), {
      hostMainAlive: true,
      inputGuardCompanionActive: false,
      activeProcessCount: 1,
    });

    const hostSock = harness.createHostAdapter(host);
    await host.startListening(hostSock);
    await harness.drain();

    // 1. Unpaired assistant trying to start session with room URL alone -> E_UNPAIRED_PEER
    const intruder = await AutomatedAssistantClient.create({ label: "Intruder" });
    intruder.pinnedHosts.set(roomId, {
      hostPeerId: await computePeerId(hostSpki),
      hostPubSpkiBytes: hostSpki,
    });
    harness.connectViewerAdapter(intruder, "192.0.2.55");
    await assert.rejects(
      () => intruder.requestSession({ roomId }),
      (err) => err instanceof ProtocolError && err.code === "E_UNPAIRED_PEER"
    );

    // 2. Trying to pair while pairing mode is closed -> E_PAIRING_CLOSED
    await assert.rejects(
      () =>
        intruder.pair({
          roomId,
          pairSecretB64: base64urlEncode(randomBytes(20)),
        }),
      (err) => err instanceof ProtocolError && err.code === "E_PAIRING_CLOSED"
    );

    // 3. Open pairing invite & test 3-strike brute-force burn -> E_PAIR_LOCKED on 3rd wrong token
    const invite1 = await host.openPairingInvite();
    await harness.drain();
    const wrongSecret = base64urlEncode(randomBytes(20));

    for (let attempt = 1; attempt <= 3; attempt++) {
      const guesser = await AutomatedAssistantClient.create({ label: `Guesser-${attempt}` });
      harness.connectViewerAdapter(guesser, `198.51.100.${10 + attempt}`);
      const expectedCode = attempt < 3 ? "E_SIG_INVALID" : "E_PAIR_LOCKED";
      await assert.rejects(
        () => guesser.pair({ roomId, pairSecretB64: wrongSecret }),
        (err) => err instanceof ProtocolError && err.code === expectedCode
      );
    }

    // 4. Rate limiting on Durable Object (>5 attempts from same IP within 10 minutes -> E_RATE_LIMITED)
    const hostPin = {
      hostPeerId: await computePeerId(hostSpki),
      hostPubSpkiBytes: hostSpki,
    };
    for (let i = 0; i < 5; i++) {
      const spammer = await AutomatedAssistantClient.create();
      spammer.pinnedHosts.set(roomId, hostPin);
      harness.connectViewerAdapter(spammer, "203.0.113.99");
      await assert.rejects(() => spammer.requestSession({ roomId }));
    }
    const sixthSpammer = await AutomatedAssistantClient.create();
    sixthSpammer.pinnedHosts.set(roomId, hostPin);
    harness.connectViewerAdapter(sixthSpammer, "203.0.113.99");
    await assert.rejects(
      () => sixthSpammer.requestSession({ roomId }),
      (err) => err instanceof ProtocolError && err.code === "E_RATE_LIMITED"
    );

    // 5. Legitimate Automated Assistant pairing with local SAS verification & local Host approval
    const invite2 = await host.openPairingInvite();
    await harness.drain();
    const assistant = await AutomatedAssistantClient.create({ label: "My Automated Assistant" });
    const { viewerSide } = harness.connectViewerAdapter(assistant, "198.51.100.200");

    const pairPromise = assistant.pair({ roomId, pairSecretB64: invite2.pairSecretB64 });
    await harness.waitUntil(() => host.state === "PENDING_PAIR_APPROVAL");
    assert.equal(host.pendingApproval.sas6Digits, assistant.lastSas6Digits, "6-digit SAS must match on both ends");
    await host.approvePairing();
    const pairResult = await pairPromise;
    assert.equal(pairResult.sas6Digits.length, 6);

    // 6. Local Rejection test: paired assistant requests session, Host clicks "Reject" -> E_USER_REJECTED
    const rejectedSessionPromise = assistant.requestSession({ roomId });
    await harness.waitUntil(() => host.state === "PENDING_SESSION_APPROVAL");
    host.rejectSession();
    await assert.rejects(
      () => rejectedSessionPromise,
      (err) => err instanceof ProtocolError && err.code === "E_USER_REJECTED"
    );

    // 7. Approved session -> verify 2-process state, then simulate sudden network drop -> must NOT stay approved!
    const approvedSessionPromise = assistant.requestSession({ roomId });
    await harness.waitUntil(() => host.state === "PENDING_SESSION_APPROVAL");
    await host.approveSession();
    await approvedSessionPromise;
    assert.equal(host.state, "ACTIVE_SESSION");
    assert.equal(host.getProcessModelState().activeProcessCount, 2, "Must report 2 processes during active session");

    // Simulate network drop
    viewerSide.disconnectFromNetwork();
    await harness.waitUntil(() => host.state === "LISTENING");
    assert.equal(host.activeSession, null);
    assert.equal(host.getProcessModelState().activeProcessCount, 1);

    // Reconnect from the SAME paired assistant MUST pause at PENDING_SESSION_APPROVAL again!
    harness.connectViewerAdapter(assistant, "198.51.100.201");
    const reconnectPromise = assistant.requestSession({ roomId });
    await harness.waitUntil(() => host.state === "PENDING_SESSION_APPROVAL");
    assert.equal(host.state, "PENDING_SESSION_APPROVAL", "Reconnect must never bypass manual local approval");
    await host.approveSession();
    await reconnectPromise;

    // 8. Instant Stop button & Pair Revocation
    host.stopImmediately();
    await harness.waitUntil(() => assistant.state === "DISCONNECTED");
    assert.equal(assistant.state, "DISCONNECTED");

    const assistantPeerId = await computePeerId(assistant.viewerPubSpkiBytes);
    assert.equal(host.revokePeer(assistantPeerId), true);
    await assert.rejects(
      () => assistant.requestSession({ roomId }),
      (err) => err instanceof ProtocolError && err.code === "E_UNPAIRED_PEER"
    );
  });
});

describe("5. End-to-End Autonomous Assistant Session, Relay Blindness & DPI Coordinate Precision", () => {
  it("drives a complete session autonomously, proves relay ciphertext blindness, and maps DPI coordinates", async () => {
    const harness = createInMemoryRelayHarness();
    const hostKp = await generateIdentityKeyPair();
    const hostSpki = await exportPublicKeySpki(hostKp.publicKey);
    const roomId = "room_e2e_agent_0000001";

    const host = new HostSessionMachine({
      roomId,
      identityKeyPair: hostKp,
      hostPubSpkiBytes: hostSpki,
      screenBounds: {
        originX: -1920,
        originY: 0,
        captureW: 1920,
        captureH: 1080,
        virtualOriginX: -1920,
        virtualOriginY: 0,
        virtualWidth: 3840,
        virtualHeight: 1080,
        dpiPercent: 125,
      },
    });
    const hostSock = harness.createHostAdapter(host);
    await host.startListening(hostSock);
    await harness.drain();

    const invite = await host.openPairingInvite();
    await harness.drain();

    const agent = await AutomatedAssistantClient.create({ label: "Current AI Assistant" });
    harness.connectViewerAdapter(agent, "198.51.100.88");

    // Step A: Pair
    const pairDone = agent.pair({ roomId, pairSecretB64: invite.pairSecretB64 });
    await harness.waitUntil(() => host.state === "PENDING_PAIR_APPROVAL");
    await host.approvePairing();
    await pairDone;

    // Step B: Request session & approve locally on Windows Host
    const sessDone = agent.requestSession({ roomId });
    await harness.waitUntil(() => host.state === "PENDING_SESSION_APPROVAL");
    await host.approveSession();
    await sessDone;
    await harness.waitUntil(() => agent.getScreenState().captureW === 1920);

    // Step C: Verify Agent received encrypted SCREEN_META (1920x1080 @ 125% DPI)
    const screen = agent.getScreenState();
    assert.equal(screen.captureW, 1920);
    assert.equal(screen.captureH, 1080);
    assert.equal(screen.dpiPercent, 125);

    // Host sends synthetic tile containing recognizable JPEG header FF D8 FF E0
    const fakeJpegBytes = new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46]);
    await host.sendScreenTiles({
      frameId: 2,
      isKeyframe: true,
      tiles: [{ x: 64, y: 128, w: 256, h: 256, data: fakeJpegBytes }],
    });
    await harness.waitUntil(() => agent.getScreenState().frameId === 2);
    assert.equal(agent.getScreenState().frameId, 2);
    assert.equal(agent.getScreenState().tilesReceived, 1);

    // Step D: Agent maps CSS-scaled browser <canvas> click (960x540 CSS box for 1920x1080 desktop)
    const mappedPx = mapCanvasPointToCapturePixel({
      clientX: 580, // 100px offset left + 480px (exact center of 960px wide canvas)
      clientY: 320, // 50px offset top + 270px (exact center of 540px tall canvas)
      rect: { left: 100, top: 50, width: 960, height: 540 },
      captureW: 1920,
      captureH: 1080,
    });
    assert.deepEqual(mappedPx, { x: 960, y: 540 });

    // Verify Win32 absolute virtual-desktop conversion (including negative multi-monitor origin)
    const winAbs = mapCapturePixelToWin32Absolute({
      px: 960,
      py: 540,
      captureOriginX: -1920,
      captureOriginY: 0,
      virtualOriginX: -1920,
      virtualOriginY: 0,
      virtualWidth: 3840,
      virtualHeight: 1080,
    });
    // Back-projecting `(dx * 3840) >> 16` as win32k does must land on exact pixel 960, 540!
    assert.equal(Math.floor((winAbs.dx * 3840) / 65536), 960);
    assert.equal(Math.floor((winAbs.dy * 1080) / 65536), 540);

    // Step E: Agent executes click, out-of-bounds click, Unicode typing, Win+E chord, and bounded drag
    const secretTypedPhrase = "نص سري للغاية SecretInput_98765";
    const ackClick = await agent.click(mappedPx.x, mappedPx.y, { button: "left", count: 1, mods: ["ctrl"] });
    const ackOob = await agent.click(1920, 1080, { button: "left", count: 1 }); // Outside 0..1919 x 0..1079
    const ackType = await agent.typeText(secretTypedPhrase);
    const ackChord = await agent.keyChord(["win"], "KeyE");
    const ackDrag = await agent.drag(100, 100, 400, 300, 300, "left");

    assert.equal(ackClick.status, INPUT_ACK_STATUS.OK);
    assert.equal(ackOob.status, INPUT_ACK_STATUS.OUT_OF_BOUNDS, "Out-of-bounds pixel must be rejected before SendInput");
    assert.equal(ackType.status, INPUT_ACK_STATUS.OK);
    assert.equal(ackChord.status, INPUT_ACK_STATUS.OK);
    assert.equal(ackDrag.status, INPUT_ACK_STATUS.OK);
    assert.equal(host.executedCommandsLog.length, 4);

    // Verify ACTUAL execution-pipeline Win32 INPUT structs for click (not just standalone mapper!)
    const clickExec = host.executedCommandsLog[0];
    const moveStruct = clickExec.events.find((e) => e.kind === 0 && (e.dwFlags & 0x0001) !== 0);
    assert.ok(moveStruct, "Click pipeline must emit absolute move event");
    assert.equal(
      moveStruct.dwFlags,
      MOUSEEVENTF.MOVE | MOUSEEVENTF.ABSOLUTE | MOUSEEVENTF.VIRTUALDESK,
      "Execution pipeline MUST include MOUSEEVENTF_VIRTUALDESK (0x4000) | MOUSEEVENTF_ABSOLUTE (0x8000) | MOUSEEVENTF_MOVE (0x0001)"
    );
    assert.equal(Math.floor((moveStruct.dx * 3840) / 65536), 960, "Executed dx in 0..65535 must resolve to exact pixel 960 on 3840 VIRTUALDESK");
    assert.equal(Math.floor((moveStruct.dy * 1080) / 65536), 540, "Executed dy in 0..65535 must resolve to exact pixel 540 on 1080 VIRTUALDESK");

    // Verify drag execution-pipeline Win32 INPUT structs start at (100,100) and release at (400,300) in VIRTUALDESK 0..65535
    const dragExec = host.executedCommandsLog[3];
    const dragFirstMove = dragExec.events[0];
    const dragLastUp = dragExec.events[dragExec.events.length - 1];
    assert.equal(Math.floor((dragFirstMove.dx * 3840) / 65536), 100);
    assert.equal(Math.floor((dragFirstMove.dy * 1080) / 65536), 100);
    assert.equal(Math.floor((dragLastUp.dx * 3840) / 65536), 400);
    assert.equal(Math.floor((dragLastUp.dy * 1080) / 65536), 300);
    assert.equal(dragLastUp.dwFlags, MOUSEEVENTF.LEFTUP);

    assert.equal(host.executedCommandsLog[1].cmd.text, secretTypedPhrase);

    // Forbid non-atomic hold commands at protocol validation layer
    assert.throws(() => validateAtomicInputCommand({ cmd_id: 99, op: "key_down", key: "MetaLeft" }));
    assert.throws(() => validateAtomicInputCommand({ cmd_id: 100, op: "mouse_drag", from_x: 0, from_y: 0, to_x: 10, to_y: 10, button: "left", duration_ms: 5000 }));

    // Step F: Prove Relay Blindness — inspect EVERY binary frame captured by the relay wiretap!
    assert.ok(harness.wiretap.binaryPackets.length >= 6);
    const secretBytes = utf8Bytes("SecretInput_98765");
    const jfifMarker = new Uint8Array([0x4a, 0x46, 0x49, 0x46]); // "JFIF"

    function containsSubarray(haystack, needle) {
      outer: for (let i = 0; i <= haystack.length - needle.length; i++) {
        for (let j = 0; j < needle.length; j++) {
          if (haystack[i + j] !== needle[j]) continue outer;
        }
        return true;
      }
      return false;
    }

    for (const pkt of harness.wiretap.binaryPackets) {
      assert.equal(containsSubarray(pkt.bytes, secretBytes), false, "Relay must never see typed text");
      assert.equal(containsSubarray(pkt.bytes, jfifMarker), false, "Relay must never see image headers");
    }

    // Step G: Multi-chunk tile splitting & reassembly
    const bigTile = randomBytes(300_000);
    const chunks = chunkTilesToPackets({
      frameId: 9,
      isKeyframe: true,
      tiles: [
        { x: 0, y: 0, w: 500, h: 500, data: bigTile },
        { x: 500, y: 0, w: 500, h: 500, data: bigTile },
      ],
      maxPayloadBytes: 400_000,
    });
    assert.equal(chunks.length, 2);
    assert.equal(decodeFrameTilesChunk(chunks[0]).chunkTotal, 2);
    assert.equal(decodeScreenMeta(encodeScreenMeta({ frameId: 9, captureW: 1920, captureH: 1080 })).captureW, 1920);

    // Step H: Clean session teardown by Agent
    await agent.endSession();
    await harness.waitUntil(() => host.state === "LISTENING");
    assert.equal(host.state, "LISTENING");
  });
});
