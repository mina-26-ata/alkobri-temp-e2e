// ALKOBRI-PROTO v1 — Windows Host Session & Pairing State Machine Prototype
// Enforces:
// - Idle on startup (opening grants zero access)
// - One-time pairing secret with 3-strike lock + 5-min TTL + local SAS confirmation
// - Mandatory explicit local user approval on EVERY session (even for paired assistant)
// - Disconnect invalidates session (reconnect requires fresh challenge + fresh local approval)
// - Instant Stop button + Pair Revocation + SendInput partial-rollback integration

import {
  ProtocolError,
  SessionCipherEndpoint,
  computePairTokenHmac,
  computePeerId,
  computeSas6Digits,
  deriveSessionKeys,
  exportPublicKeySpki,
  generateEphemeralEcdhKeyPair,
  importEcdsaPublicKeySpki,
  randomBytes,
  signTranscript,
  timingSafeEqualBytes,
  verifyTranscript,
} from "./crypto-e2ee.mjs";
import {
  INPUT_KIND,
  KEYEVENTF,
  MOD_KEY_MAP,
  MOUSEEVENTF,
  SharedInputLedger,
  buildKeyChordEvents,
  buildUnicodeTextEvents,
  executeSendInputChecked,
  makeKeyEvent,
} from "./sendinput-guard-sim.mjs";
import {
   TranscriptLayouts,
  base64urlDecode,
  base64urlEncode,
} from "./transcript.mjs";
import {
  INPUT_ACK_STATUS,
  MSG_TYPE,
  decodeInputCommand,
  decodePing,
  encodeFrameTilesChunk,
  encodeInputAck,
  encodePong,
  encodeScreenMeta,
  mapCapturePixelToWin32Absolute,
} from "./wire-frames.mjs";

export class HostSessionMachine {
  constructor({
    roomId,
    identityKeyPair,
    hostPubSpkiBytes,
    nowFn = () => Date.now(),
    sendInputDriver = (events) => events.length,
    checkBlockReasonFn = () => "UIPI",
    screenBounds = { originX: 0, originY: 0, captureW: 1920, captureH: 1080, dpiPercent: 125 },
  }) {
    this.roomId = roomId;
    this.identityKeyPair = identityKeyPair;
    this.hostPubSpkiBytes = hostPubSpkiBytes;
    this.nowFn = nowFn;
    this.sendInputDriver = sendInputDriver;
    this.checkBlockReasonFn = checkBlockReasonFn;
    this.screenBounds = screenBounds;

    this.state = "IDLE"; // IDLE | LISTENING | PENDING_PAIR_APPROVAL | PENDING_SESSION_APPROVAL | ACTIVE_SESSION
    this.socket = null;
    this.pairedPeers = new Map(); // peerId -> { peerId, label, pubSpkiBytes, pairedAtMs }
    this.activePairInvite = null; // { secretBytes, expiresAtMs, failures }
    this.challenges = new Map(); // challengeId -> { challengeId, nonceH, viewerSpkiBytes, viewerSocketId, mode, expiresAtMs, used }
    this.pendingApproval = null;
    this.activeSession = null; // { sessionId, viewerPeerId, viewerSocketId, cipher }
    this.inputLedger = new SharedInputLedger();
    this.executedCommandsLog = [];
  }

  getProcessModelState() {
    return {
      hostMainAlive: true,
      inputGuardCompanionActive: this.state === "ACTIVE_SESSION",
      activeProcessCount: this.state === "ACTIVE_SESSION" ? 2 : 1,
    };
  }

  async startListening(socketAdapter) {
    this.socket = socketAdapter;
    this.state = "LISTENING";
    await this._sendHostRegister();
  }

  async openPairingInvite() {
    if (this.state === "IDLE") {
      throw new Error("Must startListening before opening pairing");
    }
    const secretBytes = randomBytes(20); // 160-bit high-entropy one-time secret
    this.activePairInvite = {
      secretBytes,
      expiresAtMs: this.nowFn() + 300_000,
      failures: 0,
    };
    await this._sendHostRegister();
    return {
      roomId: this.roomId,
      pairSecretB64: base64urlEncode(secretBytes),
      expiresAtMs: this.activePairInvite.expiresAtMs,
    };
  }

  revokePeer(peerId) {
    const existed = this.pairedPeers.delete(peerId);
    if (this.activeSession && this.activeSession.viewerPeerId === peerId) {
      this.stopImmediately("E_UNPAIRED_PEER");
    }
    return existed;
  }

  stopImmediately(reasonCode = "E_HOST_STOPPED") {
    if (this.activeSession) {
      const { sessionId, viewerSocketId, cipher } = this.activeSession;
      cipher.destroy();
      this._flushPendingInputReleases();
      this.activeSession = null;
      if (this.socket) {
        this._sendSignedSessionEnd(viewerSocketId, sessionId, reasonCode).catch(() => {});
      }
    }
    this.pendingApproval = null;
    if (this.state !== "IDLE") {
      this.state = "LISTENING";
    }
  }

  closeApplication() {
    this.stopImmediately("E_HOST_STOPPED");
    if (this.socket) {
      this.socket.close(1000, "Host closed");
      this.socket = null;
    }
    this.activePairInvite = null;
    this.challenges.clear();
    this.state = "IDLE";
  }

  async onSignalingMessage(msg) {
    const now = this.nowFn();
    if (this.state === "IDLE") return;

    if (msg.type === "viewer_disconnected") {
      if (this.activeSession && this.activeSession.viewerSocketId === msg.viewer_socket_id) {
        // Network loss MUST terminate session and release any pending inputs;
        // subsequent reconnect MUST go through fresh challenge + fresh local approval!
        this.activeSession.cipher.destroy();
        this._flushPendingInputReleases();
        this.activeSession = null;
        this.state = "LISTENING";
      }
      if (this.pendingApproval && this.pendingApproval.viewerSocketId === msg.viewer_socket_id) {
        this.pendingApproval = null;
        this.state = "LISTENING";
      }
      return;
    }

    if (msg.type === "viewer_hello") {
      await this._handleViewerHello(msg, now);
    } else if (msg.type === "pair_request") {
      await this._handlePairRequest(msg, now);
    } else if (msg.type === "session_request") {
      await this._handleSessionRequest(msg, now);
    } else if (msg.type === "session_end") {
      if (this.activeSession && msg.session_id === this.activeSession.sessionId) {
        this.stopImmediately("E_HOST_STOPPED");
      }
    }
  }

  async onEncryptedFrame(wireBytes) {
    if (this.state !== "ACTIVE_SESSION" || !this.activeSession) {
      throw new ProtocolError("E_UNPAIRED_PEER", "No active approved session");
    }
    const { plaintext } = await this.activeSession.cipher.open(wireBytes);
    const msgType = plaintext[0];

    if (msgType === MSG_TYPE.PING) {
      const ping = decodePing(plaintext);
      const pongBytes = encodePong({ echoTsMs: ping.tsMs, hostQueueDepth: 0 });
      const sealed = await this.activeSession.cipher.seal(pongBytes);
      this.socket.sendBinary(sealed);
      return;
    }

    if (msgType === MSG_TYPE.INPUT_CMD) {
      const { cmd, valid, ackStatus } = decodeInputCommand(plaintext, this.screenBounds);
      if (!valid) {
        await this._sendInputAck(cmd.cmd_id, ackStatus, 0, 0);
        return;
      }
      if (cmd.op === "input_batch") {
        await this._executeInputBatch(cmd);
        return;
      }
      await this._executeAtomicInput(cmd);
    }
  }

  async approvePairing() {
    if (this.state !== "PENDING_PAIR_APPROVAL" || !this.pendingApproval) {
      throw new Error("No pairing request awaiting local approval");
    }
    const req = this.pendingApproval;
    this.pendingApproval = null;

    this.pairedPeers.set(req.viewerPeerId, {
      peerId: req.viewerPeerId,
      label: req.viewerLabel,
      pubSpkiBytes: req.viewerSpkiBytes,
      pairedAtMs: this.nowFn(),
    });
    // Single-use invite consumed upon pairing completion
    this.activePairInvite = null;
    this.state = "LISTENING";
    await this._sendHostRegister();

    const transcript = TranscriptLayouts.pairConfirm({
      v: 1,
      roomId: this.roomId,
      challengeId: req.challengeId,
      hostPubSpki: this.hostPubSpkiBytes,
      viewerPubSpki: req.viewerSpkiBytes,
      sas6Digits: req.sas6Digits,
    });
    const sig = await signTranscript(this.identityKeyPair.privateKey, transcript);
    this.socket.sendJson({
      type: "pair_confirm",
      v: 1,
      to_viewer_socket_id: req.viewerSocketId,
      challenge_id: req.challengeId,
      sas_6digits: req.sas6Digits,
      sig: base64urlEncode(sig),
    });
  }

  rejectPairing() {
    if (this.state !== "PENDING_PAIR_APPROVAL" || !this.pendingApproval) return;
    const req = this.pendingApproval;
    this.pendingApproval = null;
    this.state = "LISTENING";
    this._sendError(req.viewerSocketId, "E_USER_REJECTED", "Host user rejected pairing");
  }

  async approveSession() {
    if (this.state !== "PENDING_SESSION_APPROVAL" || !this.pendingApproval) {
      throw new Error("No session request awaiting local approval");
    }
    const req = this.pendingApproval;
    if (this.nowFn() > req.approvalExpiresAtMs) {
      this.pendingApproval = null;
      this.state = "LISTENING";
      this._sendError(req.viewerSocketId, "E_APPROVAL_TIMEOUT", "Local approval timed out");
      return;
    }
    this.pendingApproval = null;

    const hostEphem = await generateEphemeralEcdhKeyPair();
    const hostEphemSpki = await exportPublicKeySpki(hostEphem.publicKey);
    const sessionId = base64urlEncode(randomBytes(16));

    const keys = await deriveSessionKeys({
      myEphemPrivateKey: hostEphem.privateKey,
      peerEphemPublicSpki: req.viewerEphemSpkiBytes,
      nonceH: req.nonceH,
      nonceV: req.nonceV,
      sessionId,
    });
    const cipher = new SessionCipherEndpoint({ role: "host", keys });

    const transcript = TranscriptLayouts.sessionApproved({
      v: 1,
      roomId: this.roomId,
      sessionId,
      challengeId: req.challengeId,
      nonceH: req.nonceH,
      nonceV: req.nonceV,
      hostPubSpki: this.hostPubSpkiBytes,
      viewerPubSpki: req.viewerSpkiBytes,
      viewerEphemEcdhSpki: req.viewerEphemSpkiBytes,
      hostEphemEcdhSpki: hostEphemSpki,
      dtlsFpSha256: "",
    });
    const sig = await signTranscript(this.identityKeyPair.privateKey, transcript);

    this.activeSession = {
      sessionId,
      viewerPeerId: req.viewerPeerId,
      viewerSocketId: req.viewerSocketId,
      cipher,
    };
    this.state = "ACTIVE_SESSION";

    this.socket.sendJson({
      type: "session_approved",
      v: 1,
      to_viewer_socket_id: req.viewerSocketId,
      session_id: sessionId,
      challenge_id: req.challengeId,
      host_ephem_ecdh_spki: base64urlEncode(hostEphemSpki),
      dtls_fp_sha256: "",
      sig: base64urlEncode(sig),
    });

    // Send initial encrypted SCREEN_META
    const metaBytes = encodeScreenMeta({
      frameId: 1,
      originX: this.screenBounds.originX,
      originY: this.screenBounds.originY,
      captureW: this.screenBounds.captureW,
      captureH: this.screenBounds.captureH,
      dpiPercent: this.screenBounds.dpiPercent,
      monitorIdx: 0,
      codec: 1,
    });
    this.socket.sendBinary(await cipher.seal(metaBytes));
  }

  rejectSession() {
    if (this.state !== "PENDING_SESSION_APPROVAL" || !this.pendingApproval) return;
    const req = this.pendingApproval;
    this.pendingApproval = null;
    this.state = "LISTENING";
    this._sendError(req.viewerSocketId, "E_USER_REJECTED", "Host user rejected session");
  }

  async sendScreenTiles({ frameId, isKeyframe = false, tiles }) {
    if (this.state !== "ACTIVE_SESSION" || !this.activeSession) {
      throw new Error("No active session");
    }
    const pkt = encodeFrameTilesChunk({
      frameId,
      chunkIdx: 0,
      chunkTotal: 1,
      isKeyframe,
      tiles,
    });
    const sealed = await this.activeSession.cipher.seal(pkt);
    this.socket.sendBinary(sealed);
  }

  switchTransportEpoch() {
    if (!this.activeSession) throw new Error("No active session");
    return this.activeSession.cipher.advanceTxEpoch();
  }

  async _handleViewerHello(msg, now) {
    const viewerSocketId = msg.from_viewer_socket_id;
    let viewerSpkiBytes;
    try {
      viewerSpkiBytes = base64urlDecode(msg.viewer_pub_spki);
    } catch {
      this._sendError(viewerSocketId, "E_SIG_INVALID", "Invalid viewer SPKI");
      return;
    }

    const peerId = await computePeerId(viewerSpkiBytes);
    if (msg.mode === "session" && !this.pairedPeers.has(peerId)) {
      this._sendError(viewerSocketId, "E_UNPAIRED_PEER", "Viewer is not paired with this host");
      return;
    }
    if (msg.mode === "pair") {
      if (!this.activePairInvite) {
        this._sendError(viewerSocketId, "E_PAIRING_CLOSED", "Pairing is closed");
        return;
      }
      if (now > this.activePairInvite.expiresAtMs) {
        this.activePairInvite = null;
        this._sendError(viewerSocketId, "E_PAIR_EXPIRED", "Pairing invite expired");
        return;
      }
      if (this.activePairInvite.failures >= 3) {
        this._sendError(viewerSocketId, "E_PAIR_LOCKED", "Pairing invite locked after failed attempts");
        return;
      }
    }

    const challengeId = base64urlEncode(randomBytes(16));
    const nonceH = randomBytes(16);
    const expiresAtMs = now + 30_000;
    this.challenges.set(challengeId, {
      challengeId,
      nonceH,
      viewerSpkiBytes,
      viewerPeerId: peerId,
      viewerSocketId,
      mode: msg.mode,
      expiresAtMs,
      used: false,
    });

    const transcript = TranscriptLayouts.hostChallenge({
      v: 1,
      roomId: this.roomId,
      challengeId,
      nonceH,
      hostPubSpki: this.hostPubSpkiBytes,
      viewerPubSpki: viewerSpkiBytes,
      expiresAtMs,
    });
    const sig = await signTranscript(this.identityKeyPair.privateKey, transcript);
    this.socket.sendJson({
      type: "host_challenge",
      v: 1,
      to_viewer_socket_id: viewerSocketId,
      challenge_id: challengeId,
      nonce_h: base64urlEncode(nonceH),
      host_pub_spki: base64urlEncode(this.hostPubSpkiBytes),
      expires_at_ms: expiresAtMs,
      sig: base64urlEncode(sig),
    });
  }

  async _handlePairRequest(msg, now) {
    const viewerSocketId = msg.from_viewer_socket_id;
    const ch = this._consumeChallenge(msg.challenge_id, "pair", viewerSocketId, now);
    if (!ch) return;

    if (!this.activePairInvite) {
      this._sendError(viewerSocketId, "E_PAIRING_CLOSED", "Pairing closed");
      return;
    }
    if (now > this.activePairInvite.expiresAtMs) {
      this.activePairInvite = null;
      this._sendError(viewerSocketId, "E_PAIR_EXPIRED", "Pairing invite expired");
      return;
    }

    let nonceV, hmacBytes, sigBytes;
    try {
      nonceV = base64urlDecode(msg.nonce_v);
      hmacBytes = base64urlDecode(msg.pair_token_hmac);
      sigBytes = base64urlDecode(msg.sig);
    } catch {
      this._sendError(viewerSocketId, "E_SIG_INVALID", "Malformed pair_request fields");
      return;
    }

    const viewerPub = await importEcdsaPublicKeySpki(ch.viewerSpkiBytes);
    const transcript = TranscriptLayouts.pairRequest({
      v: 1,
      roomId: this.roomId,
      challengeId: ch.challengeId,
      nonceH: ch.nonceH,
      nonceV,
      hostPubSpki: this.hostPubSpkiBytes,
      viewerPubSpki: ch.viewerSpkiBytes,
      viewerLabel: String(msg.viewer_label || "Assistant"),
      pairTokenHmac: hmacBytes,
    });
    if (!(await verifyTranscript(viewerPub, transcript, sigBytes))) {
      this._sendError(viewerSocketId, "E_SIG_INVALID", "Invalid pair_request signature");
      return;
    }

    const expectedHmac = await computePairTokenHmac(
      this.activePairInvite.secretBytes,
      ch.challengeId,
      this.hostPubSpkiBytes,
      ch.viewerSpkiBytes
    );
    if (!timingSafeEqualBytes(hmacBytes, expectedHmac)) {
      this.activePairInvite.failures += 1;
      if (this.activePairInvite.failures >= 3) {
        this.activePairInvite = null;
        await this._sendHostRegister();
        this._sendError(viewerSocketId, "E_PAIR_LOCKED", "Pairing invite burned after 3 invalid attempts");
      } else {
        this._sendError(viewerSocketId, "E_SIG_INVALID", "Invalid pairing token proof");
      }
      return;
    }

    const sas6Digits = await computeSas6Digits({
      roomId: this.roomId,
      nonceH: ch.nonceH,
      nonceV,
      hostPubSpki: this.hostPubSpkiBytes,
      viewerPubSpki: ch.viewerSpkiBytes,
    });

    this.pendingApproval = {
      kind: "pair",
      challengeId: ch.challengeId,
      viewerPeerId: ch.viewerPeerId,
      viewerSocketId,
      viewerSpkiBytes: ch.viewerSpkiBytes,
      viewerLabel: String(msg.viewer_label || "Assistant"),
      sas6Digits,
    };
    this.state = "PENDING_PAIR_APPROVAL";
  }

  async _handleSessionRequest(msg, now) {
    const viewerSocketId = msg.from_viewer_socket_id;
    const ch = this._consumeChallenge(msg.challenge_id, "session", viewerSocketId, now);
    if (!ch) return;

    const paired = this.pairedPeers.get(ch.viewerPeerId);
    if (!paired) {
      this._sendError(viewerSocketId, "E_UNPAIRED_PEER", "Viewer key is not paired");
      return;
    }

    let nonceV, viewerEphemSpkiBytes, sigBytes;
    try {
      nonceV = base64urlDecode(msg.nonce_v);
      viewerEphemSpkiBytes = base64urlDecode(msg.viewer_ephem_ecdh_spki);
      sigBytes = base64urlDecode(msg.sig);
    } catch {
      this._sendError(viewerSocketId, "E_SIG_INVALID", "Malformed session_request");
      return;
    }

    const viewerPub = await importEcdsaPublicKeySpki(paired.pubSpkiBytes);
    const transcript = TranscriptLayouts.sessionRequest({
      v: 1,
      roomId: this.roomId,
      challengeId: ch.challengeId,
      nonceH: ch.nonceH,
      nonceV,
      hostPubSpki: this.hostPubSpkiBytes,
      viewerPubSpki: paired.pubSpkiBytes,
      viewerEphemEcdhSpki: viewerEphemSpkiBytes,
    });
    if (!(await verifyTranscript(viewerPub, transcript, sigBytes))) {
      this._sendError(viewerSocketId, "E_SIG_INVALID", "Invalid session_request signature");
      return;
    }

    this.pendingApproval = {
      kind: "session",
      challengeId: ch.challengeId,
      nonceH: ch.nonceH,
      nonceV,
      viewerPeerId: ch.viewerPeerId,
      viewerLabel: paired.label,
      viewerSocketId,
      viewerSpkiBytes: paired.pubSpkiBytes,
      viewerEphemSpkiBytes,
      approvalExpiresAtMs: now + 45_000,
    };
    this.state = "PENDING_SESSION_APPROVAL";
  }

  _consumeChallenge(challengeId, expectedMode, viewerSocketId, now) {
    const ch = this.challenges.get(challengeId);
    if (!ch) {
      this._sendError(viewerSocketId, "E_CHALLENGE_EXPIRED", "Unknown challenge");
      return null;
    }
    if (ch.used) {
      this._sendError(viewerSocketId, "E_REPLAY_DETECTED", "Challenge already consumed");
      return null;
    }
    ch.used = true;
    if (now > ch.expiresAtMs || ch.mode !== expectedMode) {
      this._sendError(viewerSocketId, "E_CHALLENGE_EXPIRED", "Challenge expired or wrong mode");
      return null;
    }
    return ch;
  }

  _toVirtualDeskAbs(px, py) {
    const sb = this.screenBounds;
    const vOriginX = sb.virtualOriginX ?? sb.originX ?? 0;
    const vOriginY = sb.virtualOriginY ?? sb.originY ?? 0;
    const vWidth = sb.virtualWidth ?? sb.captureW;
    const vHeight = sb.virtualHeight ?? sb.captureH;
    return mapCapturePixelToWin32Absolute({
      px,
      py,
      captureOriginX: sb.originX ?? 0,
      captureOriginY: sb.originY ?? 0,
      virtualOriginX: vOriginX,
      virtualOriginY: vOriginY,
      virtualWidth: vWidth,
      virtualHeight: vHeight,
    });
  }

  async _executeAtomicInput(cmd) {
    const res = this._dispatchAtomicEvents(cmd);
    await this._sendInputAck(cmd.cmd_id, res.status, res.insertedCount, res.expectedCount);
  }

  _dispatchAtomicEvents(cmd) {
    const ABS_VDESK_MOVE = MOUSEEVENTF.MOVE | MOUSEEVENTF.ABSOLUTE | MOUSEEVENTF.VIRTUALDESK; // 0xC001
    let events = [];
    let leaseDurationMs = 300;

    if (cmd.op === "key_chord") {
      events = buildKeyChordEvents({ mods: cmd.mods, key: cmd.key });
    } else if (cmd.op === "text_type") {
      events = buildUnicodeTextEvents(cmd.text);
    } else if (cmd.op === "mouse_move") {
      const { dx, dy } = this._toVirtualDeskAbs(cmd.x, cmd.y);
      events = [{ kind: INPUT_KIND.MOUSE, dx, dy, dwFlags: ABS_VDESK_MOVE }];
    } else if (cmd.op === "mouse_click") {
      const { dx, dy } = this._toVirtualDeskAbs(cmd.x, cmd.y);
      const downFlag =
        cmd.button === "right"
          ? MOUSEEVENTF.RIGHTDOWN
          : cmd.button === "middle"
            ? MOUSEEVENTF.MIDDLEDOWN
            : MOUSEEVENTF.LEFTDOWN;
      const upFlag =
        cmd.button === "right"
          ? MOUSEEVENTF.RIGHTUP
          : cmd.button === "middle"
            ? MOUSEEVENTF.MIDDLEUP
            : MOUSEEVENTF.LEFTUP;

      const modSpecs = (cmd.mods || []).map((m) => MOD_KEY_MAP[m]);
      events.push(...modSpecs.map((s) => makeKeyEvent(s, false)));
      events.push({ kind: INPUT_KIND.MOUSE, dx, dy, dwFlags: ABS_VDESK_MOVE });
      const clicks = cmd.count === 2 ? 2 : 1;
      for (let c = 0; c < clicks; c++) {
        events.push({ kind: INPUT_KIND.MOUSE, dx, dy, dwFlags: downFlag });
        events.push({ kind: INPUT_KIND.MOUSE, dx, dy, dwFlags: upFlag });
      }
      events.push(...[...modSpecs].reverse().map((s) => makeKeyEvent(s, true)));
    } else if (cmd.op === "mouse_drag") {
      leaseDurationMs = 2000;
      const startAbs = this._toVirtualDeskAbs(cmd.from_x, cmd.from_y);
      const endAbs = this._toVirtualDeskAbs(cmd.to_x, cmd.to_y);
      const downFlag = cmd.button === "right" ? MOUSEEVENTF.RIGHTDOWN : MOUSEEVENTF.LEFTDOWN;
      const upFlag = cmd.button === "right" ? MOUSEEVENTF.RIGHTUP : MOUSEEVENTF.LEFTUP;
      const steps = Math.max(2, Math.min(16, Math.round(cmd.duration_ms / 40)));

      events.push({ kind: INPUT_KIND.MOUSE, dx: startAbs.dx, dy: startAbs.dy, dwFlags: ABS_VDESK_MOVE });
      events.push({ kind: INPUT_KIND.MOUSE, dx: startAbs.dx, dy: startAbs.dy, dwFlags: downFlag });
      for (let s = 1; s <= steps; s++) {
        const ix = Math.round(cmd.from_x + ((cmd.to_x - cmd.from_x) * s) / steps);
        const iy = Math.round(cmd.from_y + ((cmd.to_y - cmd.from_y) * s) / steps);
        const stepAbs = this._toVirtualDeskAbs(ix, iy);
        events.push({ kind: INPUT_KIND.MOUSE, dx: stepAbs.dx, dy: stepAbs.dy, dwFlags: ABS_VDESK_MOVE });
      }
      events.push({ kind: INPUT_KIND.MOUSE, dx: endAbs.dx, dy: endAbs.dy, dwFlags: upFlag });
    } else if (cmd.op === "mouse_wheel") {
      const { dx, dy } = this._toVirtualDeskAbs(cmd.x, cmd.y);
      events.push({ kind: INPUT_KIND.MOUSE, dx, dy, dwFlags: ABS_VDESK_MOVE });
      if (cmd.dy) {
        events.push({ kind: INPUT_KIND.MOUSE, dx, dy, mouseData: cmd.dy, dwFlags: MOUSEEVENTF.WHEEL });
      }
      if (cmd.dx) {
        events.push({ kind: INPUT_KIND.MOUSE, dx, dy, mouseData: cmd.dx, dwFlags: MOUSEEVENTF.HWHEEL });
      }
    } else if (cmd.op === "request_keyframe") {
      const res = { status: INPUT_ACK_STATUS.OK, insertedCount: 0, expectedCount: 0 };
      this.executedCommandsLog.push({ cmd, events: [], result: res });
      return res;
    }

    const res = executeSendInputChecked({
      events,
      sendInputFn: this.sendInputDriver,
      checkBlockReasonFn: this.checkBlockReasonFn,
      ledger: this.inputLedger,
      nowMs: this.nowFn(),
      leaseDurationMs,
    });
    this.executedCommandsLog.push({ cmd, events, result: res });
    return res;
  }

  // input_batch: execute steps sequentially with REAL waits between them on the
  // host side (timed gestures: press-hold-drag, slow sweeps). One ACK at the end.
  // Aborts on the first non-OK step; force-releases any button still held.
  async _executeInputBatch(cmd) {
    const ABS_VDESK_MOVE = MOUSEEVENTF.MOVE | MOUSEEVENTF.ABSOLUTE | MOUSEEVENTF.VIRTUALDESK; // 0xC001
    const pressed = new Set();
    let inserted = 0;
    let expected = 0;
    let status = INPUT_ACK_STATUS.OK;
    const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

    for (const step of cmd.steps) {
      if (step.op === "wait") {
        await sleep(step.ms);
        continue;
      }
      let res;
      if (step.op === "mouse_button") {
        const events = [];
        if (step.x !== undefined) {
          const { dx, dy } = this._toVirtualDeskAbs(step.x, step.y);
          events.push({ kind: INPUT_KIND.MOUSE, dx, dy, dwFlags: ABS_VDESK_MOVE });
        }
        const flag =
          step.button === "right"
            ? step.down
              ? MOUSEEVENTF.RIGHTDOWN
              : MOUSEEVENTF.RIGHTUP
            : step.down
              ? MOUSEEVENTF.LEFTDOWN
              : MOUSEEVENTF.LEFTUP;
        events.push({ kind: INPUT_KIND.MOUSE, dx: 0, dy: 0, dwFlags: flag });
        res = executeSendInputChecked({
          events,
          sendInputFn: this.sendInputDriver,
          checkBlockReasonFn: this.checkBlockReasonFn,
          ledger: this.inputLedger,
          nowMs: this.nowFn(),
          leaseDurationMs: 3000,
        });
        if (res.status === INPUT_ACK_STATUS.OK) {
          if (step.down) pressed.add(step.button);
          else pressed.delete(step.button);
        }
        this.executedCommandsLog.push({ cmd: { cmd_id: cmd.cmd_id, ...step }, events, result: res });
      } else {
        res = this._dispatchAtomicEvents({ cmd_id: cmd.cmd_id, ...step });
      }
      inserted += res.insertedCount;
      expected += res.expectedCount;
      if (res.status !== INPUT_ACK_STATUS.OK) {
        status = res.status;
        break;
      }
    }

    if (pressed.size > 0) {
      const releaseEvents = [...pressed].map((b) => ({
        kind: INPUT_KIND.MOUSE,
        dx: 0,
        dy: 0,
        dwFlags: b === "right" ? MOUSEEVENTF.RIGHTUP : MOUSEEVENTF.LEFTUP,
      }));
      this.sendInputDriver(releaseEvents);
      this.executedCommandsLog.push({
        cmd: { cmd_id: cmd.cmd_id, op: "batch_force_release" },
        events: releaseEvents,
        result: { status: INPUT_ACK_STATUS.OK },
      });
    }

    await this._sendInputAck(cmd.cmd_id, status, inserted, expected);
  }

  _flushPendingInputReleases() {
    const entries = this.inputLedger.getAllEntries();
    if (entries.length === 0) return;
    const batch = entries.map((e) => e.releaseEvent);
    const inserted = this.sendInputDriver(batch);
    for (let i = 0; i < inserted; i++) {
      this.inputLedger.clearRelease(entries[i].id);
    }
  }

  async _sendInputAck(cmdId, status, insertedCount, expectedCount) {
    if (!this.activeSession || !this.socket) return;
    const ackBytes = encodeInputAck({ cmdId, status, insertedCount, expectedCount });
    const sealed = await this.activeSession.cipher.seal(ackBytes);
    this.socket.sendBinary(sealed);
  }

  async _sendHostRegister() {
    if (!this.socket) return;
    const tsMs = this.nowFn();
    const pairingOpen = Boolean(this.activePairInvite && tsMs <= this.activePairInvite.expiresAtMs);
    const transcript = TranscriptLayouts.hostRegister({
      v: 1,
      roomId: this.roomId,
      hostPubSpki: this.hostPubSpkiBytes,
      pairingOpen,
      tsMs,
    });
    const sig = await signTranscript(this.identityKeyPair.privateKey, transcript);
    this.socket.sendJson({
      type: "host_register",
      v: 1,
      room_id: this.roomId,
      host_pub_spki: base64urlEncode(this.hostPubSpkiBytes),
      pairing_open: pairingOpen,
      ts_ms: tsMs,
      sig: base64urlEncode(sig),
    });
  }

  async _sendSignedSessionEnd(viewerSocketId, sessionId, reasonCode) {
    const tsMs = this.nowFn();
    const transcript = TranscriptLayouts.sessionEnd({
      v: 1,
      sessionId,
      reasonCode,
      tsMs,
    });
    const sig = await signTranscript(this.identityKeyPair.privateKey, transcript);
    this.socket.sendJson({
      type: "session_end",
      v: 1,
      to_viewer_socket_id: viewerSocketId,
      session_id: sessionId,
      reason_code: reasonCode,
      ts_ms: tsMs,
      sig: base64urlEncode(sig),
    });
  }

  _sendError(viewerSocketId, code, message) {
    if (!this.socket) return;
    this.socket.sendJson({
      type: "error",
      v: 1,
      to_viewer_socket_id: viewerSocketId,
      code,
      message,
    });
  }
}
