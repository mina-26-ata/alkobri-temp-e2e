// ALKOBRI-PROTO v1 — Complete Trusted Local Browser UI & Automated Assistant Bridge
// Features:
//  - Persistent non-extractable ECDSA P-256 identity + paired hosts in IndexedDB
//  - Offscreen composite desktop buffer + live remote cursor overlay on <canvas>
//  - Atomic click, double-click, right-click, bounded pointer-drag, wheel, and keyboard chords
//  - Automatic WebRTC P2P DataChannel upgrade with seamless WSS fallback
//  - Heartbeat keep-alive + full deterministic `window.alkobriAgent` API for the AI Assistant

import { AutomatedAssistantClient } from "../proto/agent-client.mjs";
import { ALLOWED_KEY_CODES, mapCanvasPointToCapturePixel } from "../proto/wire-frames.mjs";
import { AssistantKeyStore } from "./idb-keystore.mjs";
import { WebRtcDataChannelUpgrader } from "./webrtc-upgrade.mjs";

const canvas = document.getElementById("remote-screen");
const ctx = canvas.getContext("2d");
const bufferCanvas = document.createElement("canvas");
bufferCanvas.width = 1280;
bufferCanvas.height = 720;
const bufferCtx = bufferCanvas.getContext("2d");

const telemetryEl = document.getElementById("session-telemetry");
const sasBadgeEl = document.getElementById("sas-badge");
const idBadgeEl = document.getElementById("assistant-id-badge");
const transportBadgeEl = document.getElementById("transport-badge");
const errorBannerEl = document.getElementById("error-banner");
const pairedSelectEl = document.getElementById("sel-paired-rooms");

const CODEC_MIME = {
  1: "image/jpeg",
  2: "image/webp",
  3: "image/png",
};

function showError(msg) {
  if (!msg) {
    errorBannerEl.style.display = "none";
    errorBannerEl.textContent = "";
    return;
  }
  errorBannerEl.textContent = msg;
  errorBannerEl.style.display = "block";
}

function buildRoomWsUrl(baseUrl, roomId) {
  const cleanBase = baseUrl.replace(/\/+$/, "");
  if (cleanBase.includes("/ws/room/")) {
    return cleanBase.includes("?") ? cleanBase : `${cleanBase}?role=viewer&v=1`;
  }
  return `${cleanBase}/ws/room/${encodeURIComponent(roomId)}?role=viewer&v=1`;
}

function openBrowserWebSocket(wsUrl) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(wsUrl);
    ws.binaryType = "arraybuffer";
    const adapter = {
      ws,
      sendJson(obj) {
        if (ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify(obj));
      },
      sendBinary(bytes) {
        if (ws.readyState === WebSocket.OPEN) ws.send(bytes);
      },
      close(code = 1000, reason = "") {
        try {
          ws.close(code, reason);
        } catch {}
      },
    };
    ws.addEventListener("open", () => resolve(adapter), { once: true });
    ws.addEventListener("error", () => reject(new Error(`تعذّر الاتصال بالوسيط: ${wsUrl}`)), {
      once: true,
    });
  });
}

async function main() {
  const keyStore = new AssistantKeyStore();
  const identity = await keyStore.getOrCreateIdentity();
  idBadgeEl.textContent = `هوية المساعد: ${identity.viewerPeerId.slice(0, 12)}…`;

  const agent = new AutomatedAssistantClient({
    identityKeyPair: identity.keyPair,
    viewerPubSpkiBytes: identity.viewerPubSpkiBytes,
    label: "المساعد الآلي (واجهة محلية موثوقة)",
  });

  const rtcUpgrader = new WebRtcDataChannelUpgrader({
    agent,
    onTransportModeChange: (mode) => {
      transportBadgeEl.textContent = `المسار: ${mode}`;
      telemetryEl.dataset.transportMode = mode;
    },
  });

  let activeSocketAdapter = null;
  let heartbeatTimer = null;

  async function refreshPairedDropdown() {
    const rooms = await keyStore.listPairedRooms();
    for (const r of rooms) {
      agent.pinnedHosts.set(r.roomId, {
        hostPeerId: r.hostPeerId,
        hostPubSpkiBytes: r.hostPubSpkiBytes,
      });
    }
    const defaultOpt = document.createElement("option");
    defaultOpt.value = "";
    defaultOpt.textContent = `— الأجهزة المقترنة محفوظًا (${rooms.length}) —`;
    pairedSelectEl.replaceChildren(defaultOpt);
    for (const r of rooms) {
      const opt = document.createElement("option");
      opt.value = r.roomId;
      opt.dataset.relayBaseUrl = r.relayBaseUrl || "";
      opt.textContent = `${r.roomId} (المضيف: ${r.hostPeerId.slice(0, 10)}…)`;
      pairedSelectEl.appendChild(opt);
    }
  }
  await refreshPairedDropdown();

  function renderCompositeCanvas() {
    ctx.clearRect(0, 0, canvas.width, canvas.height);
    ctx.drawImage(bufferCanvas, 0, 0);
    const cur = agent.screenState.cursor;
    if (cur && cur.visible && agent.state === "ACTIVE_SESSION") {
      ctx.save();
      ctx.strokeStyle = "#38bdf8";
      ctx.fillStyle = "rgba(56, 189, 248, 0.35)";
      ctx.lineWidth = 2;
      ctx.beginPath();
      ctx.arc(cur.x, cur.y, 7, 0, Math.PI * 2);
      ctx.fill();
      ctx.stroke();
      ctx.restore();
    }
  }

  agent.onStatusChange = (state) => {
    telemetryEl.dataset.sessionState = state;
    telemetryEl.textContent = `الحالة: ${state}`;
    if (agent.lastSas6Digits) {
      sasBadgeEl.textContent = `SAS: ${agent.lastSas6Digits}`;
    }
    if (state === "DISCONNECTED") {
      rtcUpgrader.close();
      transportBadgeEl.textContent = "المسار: غير متصل";
      if (heartbeatTimer) {
        clearInterval(heartbeatTimer);
        heartbeatTimer = null;
      }
    }
  };

  agent.onFrameUpdate = async (evt) => {
    if (evt.kind === "meta") {
      canvas.width = evt.meta.captureW;
      canvas.height = evt.meta.captureH;
      bufferCanvas.width = evt.meta.captureW;
      bufferCanvas.height = evt.meta.captureH;
      canvas.style.aspectRatio = `${evt.meta.captureW} / ${evt.meta.captureH}`;
      telemetryEl.dataset.screenWidth = String(evt.meta.captureW);
      telemetryEl.dataset.screenHeight = String(evt.meta.captureH);
      telemetryEl.dataset.frameId = String(evt.meta.frameId);
    } else if (evt.kind === "tiles") {
      const mime = CODEC_MIME[agent.screenState.codec] || "image/jpeg";
      for (const tile of evt.chunk.tiles) {
        const blob = new Blob([tile.data], { type: mime });
        const bmp = await createImageBitmap(blob);
        bufferCtx.drawImage(bmp, tile.x, tile.y, tile.w, tile.h);
        bmp.close();
      }
      telemetryEl.dataset.frameId = String(evt.chunk.frameId);
      renderCompositeCanvas();
    } else if (evt.kind === "cursor") {
      renderCompositeCanvas();
    }
  };

  async function ensureTransportConnected(relayBaseUrl, roomId) {
    showError("");
    if (activeSocketAdapter) {
      activeSocketAdapter.close(1000, "Reconnecting");
      activeSocketAdapter = null;
    }
    const wsUrl = buildRoomWsUrl(relayBaseUrl, roomId);
    const adapter = await openBrowserWebSocket(wsUrl);
    activeSocketAdapter = adapter;
    agent.attachSocket(adapter);

    adapter.ws.addEventListener("message", (ev) => {
      if (typeof ev.data === "string") {
        agent.onSignalingMessage(JSON.parse(ev.data)).catch((e) => showError(e.message));
      } else if (ev.data instanceof ArrayBuffer) {
        agent.onEncryptedFrame(new Uint8Array(ev.data)).catch((e) => showError(e.message));
      }
    });
    adapter.ws.addEventListener("close", () => {
      if (agent.state === "ACTIVE_SESSION") {
        agent._teardownSession("NETWORK_LOST");
      }
    });
  }

  async function pairWithHost({ relayWsUrl, roomId, pairSecretB64 }) {
    await ensureTransportConnected(relayWsUrl, roomId);
    const res = await agent.pair({ roomId, pairSecretB64 });
    await keyStore.savePairedRoom({
      roomId,
      hostPeerId: res.hostPeerId,
      hostPubSpkiBytes: res.hostPubSpkiBytes,
      relayBaseUrl: relayWsUrl,
    });
    await refreshPairedDropdown();
    return res;
  }

  async function connectSession({ relayWsUrl, roomId }) {
    await ensureTransportConnected(relayWsUrl, roomId);
    const res = await agent.requestSession({ roomId });
    await rtcUpgrader.attachToActiveSession({ expectedHostDtlsFp: res.hostDtlsFpSha256 });
    if (heartbeatTimer) clearInterval(heartbeatTimer);
    heartbeatTimer = setInterval(() => {
      if (agent.state === "ACTIVE_SESSION") {
        agent.sendPing().catch(() => {});
      }
    }, 1000);
    return res;
  }

  function recordAck(ack) {
    telemetryEl.dataset.lastAck = `${ack.cmdId}:${ack.status}`;
    return ack;
  }

  // Pointer & bounded-drag handling on <canvas>
  let dragStart = null;
  let lastMoveSentAt = 0;

  canvas.addEventListener("pointerdown", (ev) => {
    const st = agent.getScreenState();
    if (agent.state !== "ACTIVE_SESSION" || st.captureW <= 0) return;
    if (ev.button !== 0 && ev.button !== 2) return;
    canvas.focus();
    const pt = mapCanvasPointToCapturePixel({
      clientX: ev.clientX,
      clientY: ev.clientY,
      rect: canvas.getBoundingClientRect(),
      captureW: st.captureW,
      captureH: st.captureH,
    });
    dragStart = {
      x: pt.x,
      y: pt.y,
      t0: performance.now(),
      button: ev.button === 2 ? "right" : "left",
      ctrl: ev.ctrlKey,
      alt: ev.altKey,
      shift: ev.shiftKey,
    };
  });

  canvas.addEventListener("pointermove", (ev) => {
    const st = agent.getScreenState();
    if (agent.state !== "ACTIVE_SESSION" || st.captureW <= 0) return;
    const now = performance.now();
    if (now - lastMoveSentAt < 25) return;
    lastMoveSentAt = now;
    const pt = mapCanvasPointToCapturePixel({
      clientX: ev.clientX,
      clientY: ev.clientY,
      rect: canvas.getBoundingClientRect(),
      captureW: st.captureW,
      captureH: st.captureH,
    });
    agent.move(pt.x, pt.y).catch(() => {});
  });

  canvas.addEventListener("pointerup", async (ev) => {
    if (!dragStart || agent.state !== "ACTIVE_SESSION") {
      dragStart = null;
      return;
    }
    const start = dragStart;
    dragStart = null;
    const st = agent.getScreenState();
    const end = mapCanvasPointToCapturePixel({
      clientX: ev.clientX,
      clientY: ev.clientY,
      rect: canvas.getBoundingClientRect(),
      captureW: st.captureW,
      captureH: st.captureH,
    });
    const dist = Math.hypot(end.x - start.x, end.y - start.y);
    try {
      if (dist >= 6) {
        const dur = Math.min(1500, Math.max(50, Math.round(performance.now() - start.t0)));
        recordAck(await agent.drag(start.x, start.y, end.x, end.y, dur, start.button));
      } else {
        const mods = [];
        if (start.ctrl) mods.push("ctrl");
        if (start.alt) mods.push("alt");
        if (start.shift) mods.push("shift");
        recordAck(await agent.click(end.x, end.y, { button: start.button, count: 1, mods }));
      }
    } catch (e) {
      showError(e.message);
    }
  });

  canvas.addEventListener("dblclick", async (ev) => {
    const st = agent.getScreenState();
    if (agent.state !== "ACTIVE_SESSION" || st.captureW <= 0) return;
    const pt = mapCanvasPointToCapturePixel({
      clientX: ev.clientX,
      clientY: ev.clientY,
      rect: canvas.getBoundingClientRect(),
      captureW: st.captureW,
      captureH: st.captureH,
    });
    recordAck(await agent.doubleClick(pt.x, pt.y)).catch((e) => showError(e.message));
  });

  canvas.addEventListener("contextmenu", (ev) => ev.preventDefault());

  canvas.addEventListener(
    "wheel",
    async (ev) => {
      ev.preventDefault();
      const st = agent.getScreenState();
      if (agent.state !== "ACTIVE_SESSION" || st.captureW <= 0) return;
      const pt = mapCanvasPointToCapturePixel({
        clientX: ev.clientX,
        clientY: ev.clientY,
        rect: canvas.getBoundingClientRect(),
        captureW: st.captureW,
        captureH: st.captureH,
      });
      const dy = Math.max(-2400, Math.min(2400, Math.round(-ev.deltaY)));
      recordAck(await agent.wheel(pt.x, pt.y, dy, 0)).catch(() => {});
    },
    { passive: false }
  );

  // Atomic keyboard handling when <canvas> is focused (never sends bare key_down!)
  canvas.addEventListener("keydown", async (ev) => {
    if (agent.state !== "ACTIVE_SESSION") return;
    if (["Control", "Shift", "Alt", "Meta"].includes(ev.key)) return;
    ev.preventDefault();
    const mods = [];
    if (ev.ctrlKey) mods.push("ctrl");
    if (ev.altKey) mods.push("alt");
    if (ev.shiftKey) mods.push("shift");
    if (ev.metaKey) mods.push("win");

    if (mods.length === 0 && ev.key.length === 1) {
      recordAck(await agent.typeText(ev.key)).catch((e) => showError(e.message));
    } else if (ALLOWED_KEY_CODES.has(ev.code)) {
      recordAck(await agent.keyChord(mods, ev.code)).catch((e) => showError(e.message));
    }
  });

  window.addEventListener("blur", () => {
    dragStart = null;
  });

  // UI Control Wiring
  pairedSelectEl.addEventListener("change", () => {
    const sel = pairedSelectEl.selectedOptions[0];
    if (sel && sel.value) {
      document.getElementById("inp-room-id").value = sel.value;
      if (sel.dataset.relayBaseUrl) {
        document.getElementById("inp-ws-base").value = sel.dataset.relayBaseUrl;
      }
    }
  });

  document.getElementById("btn-forget-room").addEventListener("click", async () => {
    const roomId = pairedSelectEl.value || document.getElementById("inp-room-id").value.trim();
    if (!roomId) return;
    agent.pinnedHosts.delete(roomId);
    await keyStore.removePairedRoom(roomId);
    await refreshPairedDropdown();
  });

  document.getElementById("btn-pair").addEventListener("click", async () => {
    try {
      const relayWsUrl = document.getElementById("inp-ws-base").value.trim();
      const roomId = document.getElementById("inp-room-id").value.trim();
      const pairSecretB64 = document.getElementById("inp-pair-secret").value.trim();
      await pairWithHost({ relayWsUrl, roomId, pairSecretB64 });
      document.getElementById("inp-pair-secret").value = "";
    } catch (e) {
      showError(e.message);
    }
  });

  document.getElementById("btn-connect-session").addEventListener("click", async () => {
    try {
      const relayWsUrl = document.getElementById("inp-ws-base").value.trim();
      const roomId = document.getElementById("inp-room-id").value.trim();
      await connectSession({ relayWsUrl, roomId });
    } catch (e) {
      showError(e.message);
    }
  });

  document.getElementById("btn-send-text").addEventListener("click", async () => {
    const inp = document.getElementById("inp-unicode-text");
    if (!inp.value) return;
    try {
      recordAck(await agent.typeText(inp.value));
      inp.value = "";
    } catch (e) {
      showError(e.message);
    }
  });

  document.getElementById("btn-refresh-frame").addEventListener("click", () => {
    agent.requestKeyframe().catch((e) => showError(e.message));
  });

  document.getElementById("btn-copy-sas").addEventListener("click", async () => {
    if (agent.lastSas6Digits && navigator.clipboard) {
      await navigator.clipboard.writeText(agent.lastSas6Digits);
    }
  });

  document.getElementById("btn-copy-room").addEventListener("click", async () => {
    const roomId = document.getElementById("inp-room-id").value.trim();
    if (roomId && navigator.clipboard) {
      await navigator.clipboard.writeText(roomId);
    }
  });

  document.getElementById("btn-disconnect").addEventListener("click", async () => {
    rtcUpgrader.close();
    await agent.endSession();
    if (activeSocketAdapter) {
      activeSocketAdapter.close(1000, "User disconnected");
      activeSocketAdapter = null;
    }
  });

  for (const btn of document.querySelectorAll("[data-chord]")) {
    btn.addEventListener("click", async () => {
      const parts = btn.dataset.chord.split("+");
      const key = parts.pop();
      try {
        recordAck(await agent.keyChord(parts, key));
      } catch (e) {
        showError(e.message);
      }
    });
  }

  // Deterministic Programmatic Control API for the Automated Assistant
  window.alkobriAgent = {
    getIdentityInfo: () => ({ viewerPeerId: identity.viewerPeerId }),
    listPairedRooms: () => keyStore.listPairedRooms(),
    forgetPairedRoom: async (roomId) => {
      agent.pinnedHosts.delete(roomId);
      await keyStore.removePairedRoom(roomId);
      await refreshPairedDropdown();
    },
    pairWithHost,
    connectSession,
    getState: () => agent.state,
    getScreenState: () => agent.getScreenState(),
    waitForNextFrame: (timeoutMs) => agent.waitForNextFrame(timeoutMs),
    captureCanvasDataUrl: () => canvas.toDataURL("image/png"),
    click: async (x, y, opts) => recordAck(await agent.click(x, y, opts)),
    doubleClick: async (x, y, mods) => recordAck(await agent.doubleClick(x, y, mods)),
    rightClick: async (x, y, mods) => recordAck(await agent.rightClick(x, y, mods)),
    move: async (x, y) => recordAck(await agent.move(x, y)),
    drag: async (x1, y1, x2, y2, dur, btn) => recordAck(await agent.drag(x1, y1, x2, y2, dur, btn)),
    wheel: async (x, y, dy, dx) => recordAck(await agent.wheel(x, y, dy, dx)),
    keyChord: async (mods, key) => recordAck(await agent.keyChord(mods, key)),
    typeText: async (text) => recordAck(await agent.typeText(text)),
    requestKeyframe: async () => recordAck(await agent.requestKeyframe()),
    disconnect: async () => {
      rtcUpgrader.close();
      await agent.endSession();
      if (activeSocketAdapter) {
        activeSocketAdapter.close(1000, "Agent disconnected");
        activeSocketAdapter = null;
      }
    },
  };
}

main().catch((err) => showError(err.message));
