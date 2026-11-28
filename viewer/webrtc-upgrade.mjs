// Signed WebRTC DataChannel P2P Upgrade & Seamless WSS Fallback Controller
// Negotiates ordered RTCDataChannel using ECDSA-signed `webrtc_signal` envelopes,
// validates host DTLS fingerprint against `session_approved.dtls_fp_sha256` when advertised,
// advances session cipher epoch on upgrade (never resetting `txSeq`), and falls back to WSS on drop.

export class WebRtcDataChannelUpgrader {
  constructor({
    agent,
    iceServers = [{ urls: ["stun:stun.cloudflare.com:3478", "stun:stun.l.google.com:19302"] }],
    RTCPeerConnectionImpl = globalThis.RTCPeerConnection,
    onTransportModeChange = null,
  }) {
    this.agent = agent;
    this.iceServers = iceServers;
    this.RTCPeerConnectionImpl = RTCPeerConnectionImpl;
    this.onTransportModeChange = onTransportModeChange;

    this.pc = null;
    this.dc = null;
    this.activeP2P = false;
  }

  async attachToActiveSession({ expectedHostDtlsFp = "" } = {}) {
    if (!this.RTCPeerConnectionImpl || !expectedHostDtlsFp) {
      // Host did not advertise a WebRTC DTLS fingerprint -> stay cleanly on E2EE WSS channel (epoch 1)
      this._notifyMode("WSS_E2EE");
      return false;
    }

    this.close();
    const pc = new this.RTCPeerConnectionImpl({ iceServers: this.iceServers });
    this.pc = pc;

    const dc = pc.createDataChannel("alkobri-e2ee-v1", { ordered: true });
    dc.binaryType = "arraybuffer";
    this.dc = dc;

    dc.onopen = () => {
      if (this.pc !== pc) return;
      this.activeP2P = true;
      this.agent.switchTransportEpoch((bytes) => {
        if (dc.readyState === "open") {
          dc.send(bytes);
        }
      });
      this._notifyMode("WEBRTC_P2P_E2EE");
    };

    const fallbackToWss = () => {
      if (!this.activeP2P) return;
      this.activeP2P = false;
      if (this.agent.state === "ACTIVE_SESSION") {
        this.agent.switchTransportEpoch(null); // Reverts to underlying WSS binary sender on next epoch
        this._notifyMode("WSS_E2EE_FALLBACK");
      }
    };

    dc.onclose = fallbackToWss;
    dc.onerror = fallbackToWss;
    pc.oniceconnectionstatechange = () => {
      if (pc.iceConnectionState === "disconnected" || pc.iceConnectionState === "failed") {
        fallbackToWss();
      }
    };

    dc.onmessage = (ev) => {
      if (ev.data instanceof ArrayBuffer) {
        this.agent.onEncryptedFrame(new Uint8Array(ev.data));
      } else if (ev.data instanceof Uint8Array) {
        this.agent.onEncryptedFrame(ev.data);
      }
    };

    pc.onicecandidate = (ev) => {
      if (ev.candidate) {
        this.agent.sendWebrtcSignal("ice", JSON.stringify(ev.candidate)).catch(() => {});
      }
    };

    this.agent.onWebrtcSignal = async ({ kind, payloadJson }) => {
      if (this.pc !== pc) return;
      const parsed = JSON.parse(payloadJson);
      if (kind === "answer") {
        if (expectedHostDtlsFp && !verifySdpFingerprint(parsed.sdp || "", expectedHostDtlsFp)) {
          this.close();
          return;
        }
        await pc.setRemoteDescription(parsed);
      } else if (kind === "ice") {
        await pc.addIceCandidate(parsed);
      }
    };

    const offer = await pc.createOffer();
    await pc.setLocalDescription(offer);
    await this.agent.sendWebrtcSignal("offer", JSON.stringify(pc.localDescription));
    return true;
  }

  close() {
    this.activeP2P = false;
    if (this.dc) {
      try {
        this.dc.close();
      } catch {}
      this.dc = null;
    }
    if (this.pc) {
      try {
        this.pc.close();
      } catch {}
      this.pc = null;
    }
  }

  _notifyMode(mode) {
    if (this.onTransportModeChange) {
      this.onTransportModeChange(mode);
    }
  }
}

export function verifySdpFingerprint(sdpText, expectedSha256ColonHex) {
  const normExpected = expectedSha256ColonHex.trim().toUpperCase();
  const lines = sdpText.split(/\r?\n/);
  const fpLines = lines.filter((l) => l.startsWith("a=fingerprint:"));
  if (fpLines.length === 0) return false;
  return fpLines.every((line) => line.toUpperCase() === `A=FINGERPRINT:SHA-256 ${normExpected}`);
}
