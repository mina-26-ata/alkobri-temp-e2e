// ALKOBRI-PROTO v1 — Inner Binary Frame Codec & DPI-Accurate Coordinate Mapper

import { ProtocolError } from "./crypto-e2ee.mjs";
import { concatBytes, utf8Bytes } from "./transcript.mjs";

const textDecoder = new TextDecoder("utf-8", { fatal: true });

export const MSG_TYPE = {
  SCREEN_META: 0x01,
  FRAME_TILES: 0x02,
  CURSOR_POS: 0x03,
  PING: 0x04,
  PONG: 0x05,
  INPUT_ACK: 0x06,
  INPUT_CMD: 0x10,
};

export const INPUT_ACK_STATUS = {
  OK: 0,
  OUT_OF_BOUNDS: 1,
  RATE_LIMITED: 2,
  BLOCKED_BY_UIPI: 3,
  DESKTOP_UNAVAILABLE: 4,
  PARTIAL_ROLLED_BACK: 5,
  PARTIAL_RELEASE_PENDING: 6,
};

export const ALLOWED_KEY_CODES = new Set([
  "Enter",
  "Escape",
  "Tab",
  "Backspace",
  "Delete",
  "Insert",
  "Space",
  "Home",
  "End",
  "PageUp",
  "PageDown",
  "ArrowUp",
  "ArrowDown",
  "ArrowLeft",
  "ArrowRight",
  "PrintScreen",
  "MetaLeft",
  "MetaRight",
  ...Array.from({ length: 12 }, (_, i) => `F${i + 1}`),
  ...Array.from({ length: 26 }, (_, i) => `Key${String.fromCharCode(65 + i)}`),
  ...Array.from({ length: 10 }, (_, i) => `Digit${i}`),
]);

const ALLOWED_MODS = new Set(["ctrl", "alt", "shift", "win"]);
const ALLOWED_BUTTONS = new Set(["left", "right", "middle"]);

export function encodeScreenMeta({
  frameId,
  originX = 0,
  originY = 0,
  captureW,
  captureH,
  dpiPercent = 100,
  monitorIdx = 0,
  codec = 1,
}) {
  // Layout (21 bytes): [0x01][frame_id:u32][origin_x:i32][origin_y:i32][capture_w:u16][capture_h:u16][dpi_percent:u16][monitor_idx:u8][codec:u8]
  const out = new Uint8Array(21);
  const v = new DataView(out.buffer);
  v.setUint8(0, MSG_TYPE.SCREEN_META);
  v.setUint32(1, frameId >>> 0, false);
  v.setInt32(5, originX | 0, false);
  v.setInt32(9, originY | 0, false);
  v.setUint16(13, captureW, false);
  v.setUint16(15, captureH, false);
  v.setUint16(17, dpiPercent, false);
  v.setUint8(19, monitorIdx);
  v.setUint8(20, codec);
  return out;
}

export function decodeScreenMeta(bytes) {
  if (bytes.byteLength !== 21 || bytes[0] !== MSG_TYPE.SCREEN_META) {
    throw new Error("Invalid SCREEN_META frame");
  }
  const v = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  return {
    type: MSG_TYPE.SCREEN_META,
    frameId: v.getUint32(1, false),
    originX: v.getInt32(5, false),
    originY: v.getInt32(9, false),
    captureW: v.getUint16(13, false),
    captureH: v.getUint16(15, false),
    dpiPercent: v.getUint16(17, false),
    monitorIdx: v.getUint8(19),
    codec: v.getUint8(20),
  };
}

export function encodeFrameTilesChunk({
  frameId,
  chunkIdx = 0,
  chunkTotal = 1,
  isKeyframe = false,
  tiles,
}) {
  const header = new Uint8Array(10);
  const hv = new DataView(header.buffer);
  hv.setUint8(0, MSG_TYPE.FRAME_TILES);
  hv.setUint32(1, frameId >>> 0, false);
  hv.setUint8(5, chunkIdx);
  hv.setUint8(6, chunkTotal);
  hv.setUint8(7, isKeyframe ? 1 : 0);
  hv.setUint16(8, tiles.length, false);

  const parts = [header];
  for (const t of tiles) {
    const th = new Uint8Array(12);
    const tv = new DataView(th.buffer);
    tv.setUint16(0, t.x, false);
    tv.setUint16(2, t.y, false);
    tv.setUint16(4, t.w, false);
    tv.setUint16(6, t.h, false);
    tv.setUint32(8, t.data.byteLength, false);
    parts.push(th, t.data);
  }
  return concatBytes(...parts);
}

export function chunkTilesToPackets({ frameId, isKeyframe = false, tiles, maxPayloadBytes = 458752 }) {
  if (tiles.length === 0) {
    return [encodeFrameTilesChunk({ frameId, chunkIdx: 0, chunkTotal: 1, isKeyframe, tiles: [] })];
  }
  const batches = [];
  let current = [];
  let currentBytes = 10;
  for (const tile of tiles) {
    const recordSize = 12 + tile.data.byteLength;
    if (10 + recordSize > maxPayloadBytes) {
      throw new ProtocolError("E_PAYLOAD_TOO_LARGE", "Single tile exceeds max chunk payload");
    }
    if (current.length > 0 && currentBytes + recordSize > maxPayloadBytes) {
      batches.push(current);
      current = [];
      currentBytes = 10;
    }
    current.push(tile);
    currentBytes += recordSize;
  }
  if (current.length > 0) batches.push(current);

  return batches.map((batch, idx) =>
    encodeFrameTilesChunk({
      frameId,
      chunkIdx: idx,
      chunkTotal: batches.length,
      isKeyframe,
      tiles: batch,
    })
  );
}

export function decodeFrameTilesChunk(bytes) {
  if (bytes.byteLength < 10 || bytes[0] !== MSG_TYPE.FRAME_TILES) {
    throw new Error("Invalid FRAME_TILES header");
  }
  const v = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const frameId = v.getUint32(1, false);
  const chunkIdx = v.getUint8(5);
  const chunkTotal = v.getUint8(6);
  const flags = v.getUint8(7);
  const tileCount = v.getUint16(8, false);

  const tiles = [];
  let offset = 10;
  for (let i = 0; i < tileCount; i++) {
    if (offset + 12 > bytes.byteLength) {
      throw new Error("Truncated tile record header");
    }
    const x = v.getUint16(offset, false);
    const y = v.getUint16(offset + 2, false);
    const w = v.getUint16(offset + 4, false);
    const h = v.getUint16(offset + 6, false);
    const len = v.getUint32(offset + 8, false);
    offset += 12;
    if (offset + len > bytes.byteLength) {
      throw new Error("Truncated tile image payload");
    }
    tiles.push({ x, y, w, h, data: bytes.slice(offset, offset + len) });
    offset += len;
  }
  if (offset !== bytes.byteLength) {
    throw new Error("Trailing bytes in FRAME_TILES");
  }
  return {
    type: MSG_TYPE.FRAME_TILES,
    frameId,
    chunkIdx,
    chunkTotal,
    isKeyframe: (flags & 1) === 1,
    tiles,
  };
}

export function encodeCursorPos({ x, y, visible = true }) {
  const out = new Uint8Array(6);
  const v = new DataView(out.buffer);
  v.setUint8(0, MSG_TYPE.CURSOR_POS);
  v.setUint16(1, x, false);
  v.setUint16(3, y, false);
  v.setUint8(5, visible ? 1 : 0);
  return out;
}

export function decodeCursorPos(bytes) {
  if (bytes.byteLength !== 6 || bytes[0] !== MSG_TYPE.CURSOR_POS) {
    throw new Error("Invalid CURSOR_POS");
  }
  const v = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  return {
    type: MSG_TYPE.CURSOR_POS,
    x: v.getUint16(1, false),
    y: v.getUint16(3, false),
    visible: v.getUint8(5) === 1,
  };
}

export function encodePing(tsMs) {
  const out = new Uint8Array(9);
  const v = new DataView(out.buffer);
  v.setUint8(0, MSG_TYPE.PING);
  v.setBigUint64(1, BigInt(tsMs), false);
  return out;
}

export function decodePing(bytes) {
  if (bytes.byteLength !== 9 || bytes[0] !== MSG_TYPE.PING) {
    throw new Error("Invalid PING");
  }
  const v = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  return { type: MSG_TYPE.PING, tsMs: Number(v.getBigUint64(1, false)) };
}

export function encodePong({ echoTsMs, hostQueueDepth = 0 }) {
  const out = new Uint8Array(13);
  const v = new DataView(out.buffer);
  v.setUint8(0, MSG_TYPE.PONG);
  v.setBigUint64(1, BigInt(echoTsMs), false);
  v.setUint32(9, hostQueueDepth >>> 0, false);
  return out;
}

export function decodePong(bytes) {
  if (bytes.byteLength !== 13 || bytes[0] !== MSG_TYPE.PONG) {
    throw new Error("Invalid PONG");
  }
  const v = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  return {
    type: MSG_TYPE.PONG,
    echoTsMs: Number(v.getBigUint64(1, false)),
    hostQueueDepth: v.getUint32(9, false),
  };
}

export function encodeInputAck({ cmdId, status, insertedCount = 0, expectedCount = 0 }) {
  const out = new Uint8Array(10);
  const v = new DataView(out.buffer);
  v.setUint8(0, MSG_TYPE.INPUT_ACK);
  v.setUint32(1, cmdId >>> 0, false);
  v.setUint8(5, status);
  v.setUint16(6, insertedCount, false);
  v.setUint16(8, expectedCount, false);
  return out;
}

export function decodeInputAck(bytes) {
  if (bytes.byteLength !== 10 || bytes[0] !== MSG_TYPE.INPUT_ACK) {
    throw new Error("Invalid INPUT_ACK");
  }
  const v = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  return {
    type: MSG_TYPE.INPUT_ACK,
    cmdId: v.getUint32(1, false),
    status: v.getUint8(5),
    insertedCount: v.getUint16(6, false),
    expectedCount: v.getUint16(8, false),
  };
}

export function validateAtomicInputCommand(cmd, screenBounds = null) {
  if (!cmd || typeof cmd !== "object") {
    throw new Error("Input command must be an object");
  }
  if (!Number.isInteger(cmd.cmd_id) || cmd.cmd_id < 0 || cmd.cmd_id > 0xffffffff) {
    throw new Error("Invalid cmd_id");
  }
  // Explicitly forbid open-ended hold commands
  if (cmd.op === "key_down" || cmd.op === "key_up" || cmd.op === "mouse_down" || cmd.op === "mouse_up") {
    throw new Error(`Forbidden non-atomic input op: ${cmd.op}`);
  }

  const checkCoord = (x, y) => {
    if (!Number.isInteger(x) || !Number.isInteger(y) || x < 0 || y < 0 || x > 0xffff || y > 0xffff) {
      return false;
    }
    if (screenBounds && (x >= screenBounds.captureW || y >= screenBounds.captureH)) {
      return false;
    }
    return true;
  };

  switch (cmd.op) {
    case "mouse_move":
      if (!checkCoord(cmd.x, cmd.y)) return { valid: false, ackStatus: INPUT_ACK_STATUS.OUT_OF_BOUNDS };
      return { valid: true };

    case "mouse_click":
      if (!checkCoord(cmd.x, cmd.y)) return { valid: false, ackStatus: INPUT_ACK_STATUS.OUT_OF_BOUNDS };
      if (!ALLOWED_BUTTONS.has(cmd.button)) throw new Error("Invalid mouse button");
      if (cmd.count !== 1 && cmd.count !== 2) throw new Error("Click count must be 1 or 2");
      if (cmd.mods) {
        for (const m of cmd.mods) {
          if (!ALLOWED_MODS.has(m) || m === "win") throw new Error(`Invalid click modifier: ${m}`);
        }
      }
      return { valid: true };

    case "mouse_drag":
      if (!checkCoord(cmd.from_x, cmd.from_y) || !checkCoord(cmd.to_x, cmd.to_y)) {
        return { valid: false, ackStatus: INPUT_ACK_STATUS.OUT_OF_BOUNDS };
      }
      if (cmd.button !== "left" && cmd.button !== "right") throw new Error("Invalid drag button");
      if (!Number.isInteger(cmd.duration_ms) || cmd.duration_ms < 50 || cmd.duration_ms > 1500) {
        throw new Error("Drag duration_ms must be within [50, 1500]");
      }
      return { valid: true };

    case "mouse_wheel":
      if (!checkCoord(cmd.x, cmd.y)) return { valid: false, ackStatus: INPUT_ACK_STATUS.OUT_OF_BOUNDS };
      if (!Number.isInteger(cmd.dy) || cmd.dy < -2400 || cmd.dy > 2400) throw new Error("Invalid wheel dy");
      if (!Number.isInteger(cmd.dx ?? 0) || (cmd.dx ?? 0) < -2400 || (cmd.dx ?? 0) > 2400) {
        throw new Error("Invalid wheel dx");
      }
      return { valid: true };

    case "key_chord":
      if (!ALLOWED_KEY_CODES.has(cmd.key)) throw new Error(`Unsupported key code: ${cmd.key}`);
      if (!Array.isArray(cmd.mods)) throw new Error("mods must be an array");
      for (const m of cmd.mods) {
        if (!ALLOWED_MODS.has(m)) throw new Error(`Unsupported modifier: ${m}`);
      }
      return { valid: true };

    case "text_type":
      if (typeof cmd.text !== "string" || cmd.text.length === 0 || [...cmd.text].length > 512) {
        throw new Error("text_type must be 1..512 characters");
      }
      return { valid: true };

    case "request_keyframe":
      return { valid: true };

    default:
      throw new Error(`Unknown input op: ${cmd.op}`);
  }
}

export const BATCH_LIMITS = {
  maxSteps: 24,
  maxStepWaitMs: 500,
  maxTotalWaitMs: 2000,
};

function checkBatchCoord(x, y, screenBounds) {
  if (!Number.isInteger(x) || !Number.isInteger(y) || x < 0 || y < 0 || x > 0xffff || y > 0xffff) {
    return false;
  }
  if (screenBounds && (x >= screenBounds.captureW || y >= screenBounds.captureH)) {
    return false;
  }
  return true;
}

// input_batch: a bounded sequence of atomic ops executed on the host with REAL
// waits between steps (timed gestures, e.g. press-hold-drag on web knobs).
// Steps: any atomic op (except input_batch / mouse_hold_*), {"op":"wait","ms":N},
// and {"op":"mouse_button","button":"left|right","down":bool,"x"?,"y"?}.
// Every mouse_button down must be paired with a later up for the same button in
// the same batch; the host force-releases anything still down when the batch ends.
export function validateInputBatchCommand(cmd, screenBounds = null) {
  if (!cmd || typeof cmd !== "object") {
    throw new Error("Input command must be an object");
  }
  if (!Number.isInteger(cmd.cmd_id) || cmd.cmd_id < 0 || cmd.cmd_id > 0xffffffff) {
    throw new Error("Invalid cmd_id");
  }
  if (!Array.isArray(cmd.steps) || cmd.steps.length === 0 || cmd.steps.length > BATCH_LIMITS.maxSteps) {
    throw new Error(`input_batch steps must be 1..${BATCH_LIMITS.maxSteps}`);
  }
  let totalWait = 0;
  const pressed = new Set();
  for (const step of cmd.steps) {
    if (!step || typeof step !== "object") {
      throw new Error("batch step must be an object");
    }
    if (step.op === "wait") {
      if (!Number.isInteger(step.ms) || step.ms < 0 || step.ms > BATCH_LIMITS.maxStepWaitMs) {
        throw new Error(`wait ms must be 0..${BATCH_LIMITS.maxStepWaitMs}`);
      }
      totalWait += step.ms;
      continue;
    }
    if (step.op === "mouse_button") {
      if (step.button !== "left" && step.button !== "right") {
        throw new Error("Invalid mouse_button button");
      }
      if (typeof step.down !== "boolean") {
        throw new Error("mouse_button down must be a boolean");
      }
      if (step.x !== undefined && !checkBatchCoord(step.x, step.y, screenBounds)) {
        return { valid: false, ackStatus: INPUT_ACK_STATUS.OUT_OF_BOUNDS };
      }
      if (step.down) {
        if (pressed.has(step.button)) throw new Error("mouse_button down twice without up");
        pressed.add(step.button);
      } else {
        if (!pressed.has(step.button)) throw new Error("mouse_button up without a prior down");
        pressed.delete(step.button);
      }
      continue;
    }
    if (step.op === "input_batch" || (typeof step.op === "string" && step.op.startsWith("mouse_hold_"))) {
      throw new Error(`op not allowed inside input_batch: ${step.op}`);
    }
    const check = validateAtomicInputCommand({ cmd_id: cmd.cmd_id, ...step }, screenBounds);
    if (!check.valid) return check;
  }
  if (totalWait > BATCH_LIMITS.maxTotalWaitMs) {
    throw new Error(`total batch wait exceeds ${BATCH_LIMITS.maxTotalWaitMs}ms`);
  }
  if (pressed.size !== 0) {
    throw new Error("mouse_button down without a matching up in the same batch");
  }
  return { valid: true };
}

export function encodeInputCommand(cmd) {
  if (cmd && cmd.op === "input_batch") {
    validateInputBatchCommand(cmd);
  } else {
    validateAtomicInputCommand(cmd);
  }
  const jsonBytes = utf8Bytes(JSON.stringify(cmd));
  return concatBytes(new Uint8Array([MSG_TYPE.INPUT_CMD]), jsonBytes);
}

export function decodeInputCommand(bytes, screenBounds = null) {
  if (bytes.byteLength < 2 || bytes[0] !== MSG_TYPE.INPUT_CMD) {
    throw new Error("Invalid INPUT_CMD frame");
  }
  const cmd = JSON.parse(textDecoder.decode(bytes.subarray(1)));
  const check = cmd && cmd.op === "input_batch"
    ? validateInputBatchCommand(cmd, screenBounds)
    : validateAtomicInputCommand(cmd, screenBounds);
  return { cmd, ...check };
}

/**
 * Maps browser client pointer coordinates on a rendered <canvas> (accounting for CSS scaling
 * and optional letterbox/pillarbox) to exact physical capture pixel [0..captureW-1, 0..captureH-1].
 */
export function mapCanvasPointToCapturePixel({ clientX, clientY, rect, captureW, captureH }) {
  if (rect.width <= 0 || rect.height <= 0 || captureW <= 0 || captureH <= 0) {
    throw new Error("Invalid canvas rect or capture dimensions");
  }
  const u = Math.min(1, Math.max(0, (clientX - rect.left) / rect.width));
  const v = Math.min(1, Math.max(0, (clientY - rect.top) / rect.height));
  return {
    x: Math.round(u * (captureW - 1)),
    y: Math.round(v * (captureH - 1)),
  };
}

/**
 * Converts physical pixel on a captured monitor (originX + px, originY + py)
 * to Win32 SendInput normalized virtual-desktop [0..65535] coordinates
 * (MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK)
 * with half-pixel rounding compensation so integer division in win32k never shifts by 1px.
 */
export function mapCapturePixelToWin32Absolute({
  px,
  py,
  captureOriginX = 0,
  captureOriginY = 0,
  virtualOriginX = 0,
  virtualOriginY = 0,
  virtualWidth,
  virtualHeight,
}) {
  if (virtualWidth <= 0 || virtualHeight <= 0) {
    throw new Error("Invalid virtual desktop dimensions");
  }
  const globalX = captureOriginX + px;
  const globalY = captureOriginY + py;
  const relX = globalX - virtualOriginX;
  const relY = globalY - virtualOriginY;

  const dx = Math.floor((relX * 65536) / virtualWidth) + Math.ceil(65536 / (2 * virtualWidth));
  const dy = Math.floor((relY * 65536) / virtualHeight) + Math.ceil(65536 / (2 * virtualHeight));
  return {
    dx: Math.min(65535, Math.max(0, dx)),
    dy: Math.min(65535, Math.max(0, dy)),
    globalX,
    globalY,
  };
}
