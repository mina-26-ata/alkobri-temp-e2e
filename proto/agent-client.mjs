// ALKOBRI-PROTO v1 — Reference Automated Assistant Client & Browser Agent Driver
// Drives pairing, authenticated E2EE session setup, WebRTC signed signaling, live screen decoding,
// deterministic atomic input commands with cryptographic INPUT_ACK resolution, and clean teardown.

import {
  ProtocolError,
  SessionCipherEndpoint,
  computePairTokenHmac,
  computePeerId,
  computeSas6Digits,
  deriveSessionKeys,
  exportPublicKeySpki,
  generateEphemeralEcdhKeyPair,
  generateIdentityKeyPair,
  importEcdsaPublicKeySpki,
  randomBytes,
  signTranscript,
  timingSafeEqualBytes,
  verifyTranscript,
} from "./crypto-e2ee.mjs";
import {
  TranscriptLayouts,
  base64urlDecode,
  base64urlEncode,
} from "./transcript.mjs";
import {
  MSG_TYPE,
  decodeCursorPos,
  decodeFrameTilesChunk,
  decodeInputAck,
  decodePong,
  decodeScreenMeta,
  encodeInputCommand,
  encodePing,
} from "./wire-frames.mjs";

export class AutomatedAssistantClient {
  constructor({ identityKeyPair, viewerPubSpkiBytes, label = "Al-Kobri Automated Assistant" }) {
    this.identityKeyPair = identityKeyPair;
    this.viewerPubSpkiBytes = viewerPubSpkiBytes;
    this.label = label;

    this.pinnedHosts = new Map(); // roomId -> { hostPeerId, hostPubSpkiBytes }
    this.socket = null;
    this.binarySenderOverride = null;
    this.state = "DISCONNECTED";
    this.cipher = null;
    this.activeRoomId = null;
    this.sessionId = null;
    this.hostDtlsFpSha256 = "";
    this.lastSas6Digits = null;

    this.screenState = {
      frameId: 0,
      originX: 0,
      originY: 0,
      captureW: 0,
      captureH: 0,
      dpiPercent: 100,
      codec: 1,
      tilesReceived: 0,
      cursor: { x: 0, y: 0, visible: true },
    };

    this._nextCmdId = 1;
    this._txSignalSeq = 1;
    this._rxSignalSeq = 0;
    this._pendingAcks = new Map();
    this._pendingWaiters = [];
    this._frameWaiters = [];
    this._earlyFrames = [];
    this.onFrameUpdate = null;
    this.onStatusChange = null;
    this.onWebrtcSignal = null;
  }

  static async create({ label } = {}) {
    const kp = await generateIdentityKeyPair({ extractable: false });
    const spki = await exportPublicKeySpki(kp.publicKey);
    return new AutomatedAssistantClient({
      identityKeyPair: kp,
      viewerPubSpkiBytes: spki,
      label,
    });
  }

  attachSocket(socketAdapter) {
    this.socket = socketAdapter;
    this.binarySenderOverride = null;
    this._setState("CONNECTED_SIGNALING");
  }

  async pair({ roomId, pairSecretB64, expectedHostPeerId = null }) {
    if (!this.socket) throw new Error("Socket not attached");
    const pairSecretBytes = base64urlDecode(pairSecretB64 || "");

    const challengeMsg = await this._sendHelloAndWaitChallenge(roomId, "pair");
    const hostSpkiBytes = base64urlDecode(challengeMsg.host_pub_spki);
    const hostPeerId = await computePeerId(hostSpkiBytes);
    if (expectedHostPeerId && hostPeerId !== expectedHostPeerId) {
      throw new ProtocolError("E_SIG_INVALID", "Host peer ID mismatch during pairing");
    }

    const nonceH = base64urlDecode(challengeMsg.nonce_h);
    const nonceV = randomBytes(16);
    const hmac = await computePairTokenHmac(
      pairSecretBytes,
      challengeMsg.challenge_id,
      hostSpkiBytes,
      this.viewerPubSpkiBytes
    );

    const reqTranscript = TranscriptLayouts.pairRequest({
      v: 1,
      roomId,
      challengeId: challengeMsg.challenge_id,
      nonceH,
      nonceV,
      hostPubSpki: hostSpkiBytes,
      viewerPubSpki: this.viewerPubSpkiBytes,
      viewerLabel: this.label,
      pairTokenHmac: hmac,
    });
    const sig = await signTranscript(this.identityKeyPair.privateKey, reqTranscript);

    this.lastSas6Digits = await computeSas6Digits({
      roomId,
      nonceH,
      nonceV,
      hostPubSpki: hostSpkiBytes,
      viewerPubSpki: this.viewerPubSpkiBytes,
    });
    this._setState("AWAITING_HOST_PAIR_APPROVAL");

    const confirmPromise = this._waitForMessage(["pair_confirm"], 70000);
    this.socket.sendJson({
      type: "pair_request",
      v: 1,
      challenge_id: challengeMsg.challenge_id,
      nonce_v: base64urlEncode(nonceV),
      viewer_label: this.label,
      pair_token_hmac: base64urlEncode(hmac),
      sig: base64urlEncode(sig),
    });

    const confirmMsg = await confirmPromise;
    const hostPub = await importEcdsaPublicKeySpki(hostSpkiBytes);
    const confirmTranscript = TranscriptLayouts.pairConfirm({
      v: 1,
      roomId,
      challengeId: challengeMsg.challenge_id,
      hostPubSpki: hostSpkiBytes,
      viewerPubSpki: this.viewerPubSpkiBytes,
      sas6Digits: confirmMsg.sas_6digits,
    });
    const validSig = await verifyTranscript(
      hostPub,
      confirmTranscript,
      base64urlDecode(confirmMsg.sig)
    );
    if (!validSig || confirmMsg.sas_6digits !== this.lastSas6Digits) {
      throw new ProtocolError("E_SIG_INVALID", "Invalid pair_confirm signature or SAS mismatch");
    }

    this.pinnedHosts.set(roomId, { hostPeerId, hostPubSpkiBytes: hostSpkiBytes });
    this._setState("PAIRED");
    return { roomId, hostPeerId, hostPubSpkiBytes: hostSpkiBytes, sas6Digits: this.lastSas6Digits };
  }

  async requestSession({ roomId }) {
    const pinned = this.pinnedHosts.get(roomId);
    if (!pinned) {
      throw new ProtocolError("E_UNPAIRED_PEER", "Room is not paired locally in assistant");
    }

    const challengeMsg = await this._sendHelloAndWaitChallenge(roomId, "session");
    const hostSpkiBytes = base64urlDecode(challengeMsg.host_pub_spki);
    if (!timingSafeEqualBytes(hostSpkiBytes, pinned.hostPubSpkiBytes)) {
      throw new ProtocolError("E_SIG_INVALID", "Host public key does not match pinned host identity");
    }

    const nonceH = base64urlDecode(challengeMsg.nonce_h);
    const nonceV = randomBytes(16);
    const ephem = await generateEphemeralEcdhKeyPair();
    const viewerEphemSpki = await exportPublicKeySpki(ephem.publicKey);

    const reqTranscript = TranscriptLayouts.sessionRequest({
      v: 1,
      roomId,
      challengeId: challengeMsg.challenge_id,
      nonceH,
      nonceV,
      hostPubSpki: pinned.hostPubSpkiBytes,
      viewerPubSpki: this.viewerPubSpkiBytes,
      viewerEphemEcdhSpki: viewerEphemSpki,
    });
    const sig = await signTranscript(this.identityKeyPair.privateKey, reqTranscript);

    this._setState("AWAITING_HOST_SESSION_APPROVAL");
    const approvedPromise = this._waitForMessage(["session_approved"], 70000);
    this.socket.sendJson({
      type: "session_request",
      v: 1,
      challenge_id: challengeMsg.challenge_id,
      nonce_v: base64urlEncode(nonceV),
      viewer_ephem_ecdh_spki: base64urlEncode(viewerEphemSpki),
      sig: base64urlEncode(sig),
    });

    const approvedMsg = await approvedPromise;
    const hostEphemSpki = base64urlDecode(approvedMsg.host_ephem_ecdh_spki);
    const hostPub = await importEcdsaPublicKeySpki(pinned.hostPubSpkiBytes);
    const approvedTranscript = TranscriptLayouts.sessionApproved({
      v: 1,
      roomId,
      sessionId: approvedMsg.session_id,
      challengeId: challengeMsg.challenge_id,
      nonceH,
      nonceV,
      hostPubSpki: pinned.hostPubSpkiBytes,
      viewerPubSpki: this.viewerPubSpkiBytes,
      viewerEphemEcdhSpki: viewerEphemSpki,
      hostEphemEcdhSpki: hostEphemSpki,
      dtlsFpSha256: approvedMsg.dtls_fp_sha256 || "",
    });
    if (
      !(await verifyTranscript(hostPub, approvedTranscript, base64urlDecode(approvedMsg.sig)))
    ) {
      throw new ProtocolError("E_SIG_INVALID", "Invalid session_approved signature");
    }

    const keys = await deriveSessionKeys({
      myEphemPrivateKey: ephem.privateKey,
      peerEphemPublicSpki: hostEphemSpki,
      nonceH,
      nonceV,
      sessionId: approvedMsg.session_id,
    });
    this.cipher = new SessionCipherEndpoint({ role: "viewer", keys });
    this.activeRoomId = roomId;
    this.sessionId = approvedMsg.session_id;
    this.hostDtlsFpSha256 = approvedMsg.dtls_fp_sha256 || "";
    this._txSignalSeq = 1;
    this._rxSignalSeq = 0;
    this._setState("ACTIVE_SESSION");

    const early = this._earlyFrames.splice(0);
    for (const wire of early) {
      await this.onEncryptedFrame(wire);
    }
    return {
      sessionId: this.sessionId,
      hostDtlsFpSha256: this.hostDtlsFpSha256,
    };
  }

  async sendWebrtcSignal(kind, payloadJson) {
    this._ensureActive();
    const signalSeq = this._txSignalSeq++;
    const transcript = TranscriptLayouts.webrtcSignal({
      v: 1,
      sessionId: this.sessionId,
      signalSeq,
      kind,
      payloadJson,
    });
    const sig = await signTranscript(this.identityKeyPair.privateKey, transcript);
    this.socket.sendJson({
      type: "webrtc_signal",
      v: 1,
      session_id: this.sessionId,
      signal_seq: signalSeq,
      kind,
      payload_json: payloadJson,
      sig: base64urlEncode(sig),
    });
  }

  async onSignalingMessage(msg) {
    if (msg.type === "error") {
      const err = new ProtocolError(msg.code, msg.message);
      const waiters = this._pendingWaiters.splice(0);
      for (const w of waiters) w.reject(err);
      if (msg.code === "E_HOST_STOPPED" || msg.code === "E_UNPAIRED_PEER") {
        this._teardownSession(msg.code);
      }
      return;
    }

    if (msg.type === "session_end") {
      this._teardownSession(msg.reason_code || "E_HOST_STOPPED");
      return;
    }

    if (msg.type === "webrtc_signal" && this.state === "ACTIVE_SESSION" && this.activeRoomId) {
      if (msg.session_id !== this.sessionId || msg.signal_seq <= this._rxSignalSeq) return;
      const pinned = this.pinnedHosts.get(this.activeRoomId);
      if (!pinned) return;
      const hostPub = await importEcdsaPublicKeySpki(pinned.hostPubSpkiBytes);
      const tr = TranscriptLayouts.webrtcSignal({
        v: 1,
        sessionId: msg.session_id,
        signalSeq: msg.signal_seq,
        kind: msg.kind,
        payloadJson: msg.payload_json,
      });
      if (await verifyTranscript(hostPub, tr, base64urlDecode(msg.sig))) {
        this._rxSignalSeq = msg.signal_seq;
        if (this.onWebrtcSignal) {
          await this.onWebrtcSignal({ kind: msg.kind, payloadJson: msg.payload_json });
        }
      }
      return;
    }

    for (let i = 0; i < this._pendingWaiters.length; i++) {
      const w = this._pendingWaiters[i];
      if (w.types.includes(msg.type)) {
        this._pendingWaiters.splice(i, 1);
        w.resolve(msg);
        return;
      }
    }
  }

  async onEncryptedFrame(wireBytes) {
    if (this.state === "AWAITING_HOST_SESSION_APPROVAL" && !this.cipher) {
      if (this._earlyFrames.length < 32) {
        this._earlyFrames.push(wireBytes);
      }
      return;
    }
    if (!this.cipher || this.state !== "ACTIVE_SESSION") return;
    const { plaintext, epochAdvanced, seqGap } = await this.cipher.open(wireBytes);
    const type = plaintext[0];

    if (type === MSG_TYPE.SCREEN_META) {
      const meta = decodeScreenMeta(plaintext);
      Object.assign(this.screenState, {
        frameId: meta.frameId,
        originX: meta.originX,
        originY: meta.originY,
        captureW: meta.captureW,
        captureH: meta.captureH,
        dpiPercent: meta.dpiPercent,
        codec: meta.codec,
      });
      if (this.onFrameUpdate) await this.onFrameUpdate({ kind: "meta", meta });
      this._notifyFrameWaiters(meta.frameId);
    } else if (type === MSG_TYPE.FRAME_TILES) {
      const chunk = decodeFrameTilesChunk(plaintext);
      this.screenState.frameId = chunk.frameId;
      this.screenState.tilesReceived += chunk.tiles.length;
      if (this.onFrameUpdate) await this.onFrameUpdate({ kind: "tiles", chunk });
      if (chunk.chunkIdx + 1 >= chunk.chunkTotal) {
        this._notifyFrameWaiters(chunk.frameId);
      }
    } else if (type === MSG_TYPE.CURSOR_POS) {
      this.screenState.cursor = decodeCursorPos(plaintext);
      if (this.onFrameUpdate) await this.onFrameUpdate({ kind: "cursor", cursor: this.screenState.cursor });
    } else if (type === MSG_TYPE.PONG) {
      decodePong(plaintext);
    } else if (type === MSG_TYPE.INPUT_ACK) {
      const ack = decodeInputAck(plaintext);
      const pending = this._pendingAcks.get(ack.cmdId);
      if (pending) {
        this._pendingAcks.delete(ack.cmdId);
        pending.resolve(ack);
      }
    }

    if (epochAdvanced && seqGap) {
      this.requestKeyframe().catch(() => {});
    }
  }

  waitForNextFrame(timeoutMs = 5000) {
    this._ensureActive();
    const baseline = this.screenState.frameId;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        const idx = this._frameWaiters.indexOf(entry);
        if (idx >= 0) this._frameWaiters.splice(idx, 1);
        reject(new Error("Timed out waiting for next screen frame"));
      }, timeoutMs);
      const entry = {
        baseline,
        resolve: (frameId) => {
          clearTimeout(timer);
          resolve(frameId);
        },
      };
      this._frameWaiters.push(entry);
    });
  }

  async click(x, y, { button = "left", count = 1, mods = [] } = {}) {
    return this._sendCommandAndWaitAck({ op: "mouse_click", x, y, button, count, mods });
  }

  async doubleClick(x, y, mods = []) {
    return this.click(x, y, { button: "left", count: 2, mods });
  }

  async rightClick(x, y, mods = []) {
    return this.click(x, y, { button: "right", count: 1, mods });
  }

  async move(x, y) {
    return this._sendCommandAndWaitAck({ op: "mouse_move", x, y });
  }

  async drag(fromX, fromY, toX, toY, durationMs = 250, button = "left") {
    return this._sendCommandAndWaitAck({
      op: "mouse_drag",
      from_x: fromX,
      from_y: fromY,
      to_x: toX,
      to_y: toY,
      duration_ms: durationMs,
      button,
    });
  }

  async wheel(x, y, dy, dx = 0) {
    return this._sendCommandAndWaitAck({ op: "mouse_wheel", x, y, dy, dx });
  }

  // input_batch: one INPUT_CMD carrying a bounded step list; the host executes the
  // steps with REAL waits between them (timed gestures) and ACKs once at the end.
  // Steps: atomic ops (mouse_move/mouse_click/mouse_drag/mouse_wheel/key_chord/text_type),
  // { op: "wait", ms }, { op: "mouse_button", button, down, x?, y? }.
  async batch(steps) {
    return this._sendCommandAndWaitAck({ op: "input_batch", steps });
  }

  async keyChord(mods, key) {
    return this._sendCommandAndWaitAck({ op: "key_chord", mods, key });
  }

  async typeText(text) {
    return this._sendCommandAndWaitAck({ op: "text_type", text });
  }

  async requestKeyframe() {
    return this._sendCommandAndWaitAck({ op: "request_keyframe" });
  }

  async sendPing(nowMs = Date.now()) {
    this._ensureActive();
    const sealed = await this.cipher.seal(encodePing(nowMs));
    this._sendEncryptedWire(sealed);
  }

  switchTransportEpoch(newBinarySender = undefined) {
    this._ensureActive();
    const ep = this.cipher.advanceTxEpoch();
    if (newBinarySender !== undefined) {
      this.binarySenderOverride = newBinarySender;
    }
    return ep;
  }

  async endSession(nowMs = Date.now()) {
    if (!this.sessionId || !this.socket) return;
    const sid = this.sessionId;
    const transcript = TranscriptLayouts.sessionEnd({
      v: 1,
      sessionId: sid,
      reasonCode: "VIEWER_CLOSED",
      tsMs: nowMs,
    });
    const sig = await signTranscript(this.identityKeyPair.privateKey, transcript);
    this.socket.sendJson({
      type: "session_end",
      v: 1,
      session_id: sid,
      reason_code: "VIEWER_CLOSED",
      ts_ms: nowMs,
      sig: base64urlEncode(sig),
    });
    this._teardownSession("VIEWER_CLOSED");
  }

  getScreenState() {
    return structuredClone(this.screenState);
  }

  _sendEncryptedWire(sealedBytes) {
    if (this.binarySenderOverride) {
      this.binarySenderOverride(sealedBytes);
    } else {
      this.socket.sendBinary(sealedBytes);
    }
  }

  _notifyFrameWaiters(frameId) {
    for (let i = this._frameWaiters.length - 1; i >= 0; i--) {
      if (frameId > this._frameWaiters[i].baseline) {
        const w = this._frameWaiters.splice(i, 1)[0];
        w.resolve(frameId);
      }
    }
  }

  async _sendHelloAndWaitChallenge(roomId, mode) {
    const chPromise = this._waitForMessage(["host_challenge"]);
    this.socket.sendJson({
      type: "viewer_hello",
      v: 1,
      room_id: roomId,
      mode,
      viewer_pub_spki: base64urlEncode(this.viewerPubSpkiBytes),
      viewer_label: this.label,
    });
    const ch = await chPromise;
    const hostSpkiBytes = base64urlDecode(ch.host_pub_spki);
    const hostPub = await importEcdsaPublicKeySpki(hostSpkiBytes);
    const transcript = TranscriptLayouts.hostChallenge({
      v: 1,
      roomId,
      challengeId: ch.challenge_id,
      nonceH: base64urlDecode(ch.nonce_h),
      hostPubSpki: hostSpkiBytes,
      viewerPubSpki: this.viewerPubSpkiBytes,
      expiresAtMs: ch.expires_at_ms,
    });
    if (!(await verifyTranscript(hostPub, transcript, base64urlDecode(ch.sig)))) {
      throw new ProtocolError("E_SIG_INVALID", "Invalid host_challenge signature");
    }
    return ch;
  }

  async _sendCommandAndWaitAck(partialCmd) {
    this._ensureActive();
    const cmdId = this._nextCmdId++;
    const fullCmd = { cmd_id: cmdId, ...partialCmd };
    const encoded = encodeInputCommand(fullCmd);
    const ackPromise = new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this._pendingAcks.delete(cmdId);
        reject(new ProtocolError("E_TIMEOUT", `No INPUT_ACK for cmd ${cmdId} within 10s`));
      }, 10000);
      this._pendingAcks.set(cmdId, {
        resolve: (a) => { clearTimeout(timer); resolve(a); },
        reject: (e) => { clearTimeout(timer); reject(e); },
      });
    });
    const sealed = await this.cipher.seal(encoded);
    this._sendEncryptedWire(sealed);
    return ackPromise;
  }

  // Every wait is bounded so a silent peer can never hang the controller forever.
  // Pair/session waits use 70s because the host's local consent dialog can stay open for 45s.
  _waitForMessage(types, timeoutMs = 20000) {
    return new Promise((resolve, reject) => {
      const entry = {
        types,
        resolve: (m) => { clearTimeout(timer); resolve(m); },
        reject: (e) => { clearTimeout(timer); reject(e); },
      };
      const timer = setTimeout(() => {
        const i = this._pendingWaiters.indexOf(entry);
        if (i >= 0) this._pendingWaiters.splice(i, 1);
        reject(new ProtocolError("E_TIMEOUT", `Timed out waiting for ${types.join("/")} after ${timeoutMs}ms`));
      }, timeoutMs);
      this._pendingWaiters.push(entry);
    });
  }

  _teardownSession(reason) {
    if (this.cipher) {
      this.cipher.destroy();
      this.cipher = null;
    }
    this.binarySenderOverride = null;
    this.sessionId = null;
    this.activeRoomId = null;
    this._earlyFrames.length = 0;
    for (const p of this._pendingAcks.values()) {
      p.reject(new ProtocolError(reason, `Session ended: ${reason}`));
    }
    this._pendingAcks.clear();
    this._setState("DISCONNECTED");
  }

  _ensureActive() {
    if (!this.cipher || this.state !== "ACTIVE_SESSION") {
      throw new ProtocolError("E_HOST_STOPPED", "Session is not active");
    }
  }

  _setState(nextState) {
    this.state = nextState;
    if (this.onStatusChange) this.onStatusChange(nextState);
  }
}
