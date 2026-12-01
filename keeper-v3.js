var __defProp = Object.defineProperty;
var __name = (target, value) => __defProp(target, "name", { value, configurable: true });

// src/index.mjs
import { DurableObject } from "cloudflare:workers";

// proto/transcript.mjs
var textEncoder = new TextEncoder();
var SIG_DOMAIN_BYTES = textEncoder.encode("ALKOBRI-SIG-v1\0");
var PAIR_HMAC_DOMAIN_BYTES = textEncoder.encode("ALKOBRI-PAIR-TOKEN-v1\0");
function utf8Bytes(str) {
  if (typeof str !== "string") {
    throw new TypeError("Expected string for UTF-8 encoding");
  }
  return textEncoder.encode(str);
}
__name(utf8Bytes, "utf8Bytes");
function u8Bytes(val) {
  if (!Number.isInteger(val) || val < 0 || val > 255) {
    throw new RangeError(`Invalid uint8 value: ${val}`);
  }
  return new Uint8Array([val]);
}
__name(u8Bytes, "u8Bytes");
function u32BeBytes(val) {
  if (!Number.isInteger(val) || val < 0 || val > 4294967295) {
    throw new RangeError(`Invalid uint32 value: ${val}`);
  }
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, val, false);
  return out;
}
__name(u32BeBytes, "u32BeBytes");
function u64BeBytes(val) {
  const big = typeof val === "bigint" ? val : BigInt(val);
  if (big < 0n || big > 0xffffffffffffffffn) {
    throw new RangeError(`Invalid uint64 value: ${val}`);
  }
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, big, false);
  return out;
}
__name(u64BeBytes, "u64BeBytes");
function concatBytes(...arrays) {
  let total = 0;
  for (const arr of arrays) {
    if (!(arr instanceof Uint8Array)) {
      throw new TypeError("All chunks must be Uint8Array");
    }
    total += arr.byteLength;
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const arr of arrays) {
    out.set(arr, offset);
    offset += arr.byteLength;
  }
  return out;
}
__name(concatBytes, "concatBytes");
function base64urlEncode(bytes) {
  if (!(bytes instanceof Uint8Array)) {
    throw new TypeError("Expected Uint8Array");
  }
  let binary = "";
  const chunkSize = 32768;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}
__name(base64urlEncode, "base64urlEncode");
function base64urlDecode(str) {
  if (typeof str !== "string" || !/^[A-Za-z0-9_-]*$/.test(str)) {
    throw new Error("Invalid base64url string");
  }
  const padLen = (4 - str.length % 4) % 4;
  const b642 = str.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat(padLen);
  const binary = atob(b642);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}
__name(base64urlDecode, "base64urlDecode");
function buildSigningTranscript(msgType, fieldByteArrays) {
  if (typeof msgType !== "string" || msgType.length === 0 || msgType.includes("\0")) {
    throw new Error("Invalid message type for transcript");
  }
  const typeBytes = textEncoder.encode(`${msgType}\0`);
  const parts = [SIG_DOMAIN_BYTES, typeBytes];
  for (const field of fieldByteArrays) {
    if (!(field instanceof Uint8Array)) {
      throw new TypeError("Transcript field must be Uint8Array");
    }
    parts.push(u32BeBytes(field.byteLength), field);
  }
  return concatBytes(...parts);
}
__name(buildSigningTranscript, "buildSigningTranscript");
function buildPairTokenHmacInput(challengeId, hostPubSpki, viewerPubSpki) {
  const ch = utf8Bytes(challengeId);
  return concatBytes(
    PAIR_HMAC_DOMAIN_BYTES,
    u32BeBytes(ch.byteLength),
    ch,
    u32BeBytes(hostPubSpki.byteLength),
    hostPubSpki,
    u32BeBytes(viewerPubSpki.byteLength),
    viewerPubSpki
  );
}
__name(buildPairTokenHmacInput, "buildPairTokenHmacInput");
var TranscriptLayouts = {
  hostRegister({ v = 1, roomId, hostPubSpki, pairingOpen, tsMs }) {
    return buildSigningTranscript("host_register", [
      u8Bytes(v),
      utf8Bytes(roomId),
      hostPubSpki,
      u8Bytes(pairingOpen ? 1 : 0),
      u64BeBytes(tsMs)
    ]);
  },
  hostChallenge({ v = 1, roomId, challengeId, nonceH, hostPubSpki, viewerPubSpki, expiresAtMs }) {
    if (nonceH.byteLength !== 16) throw new Error("nonceH must be 16 bytes");
    return buildSigningTranscript("host_challenge", [
      u8Bytes(v),
      utf8Bytes(roomId),
      utf8Bytes(challengeId),
      nonceH,
      hostPubSpki,
      viewerPubSpki,
      u64BeBytes(expiresAtMs)
    ]);
  },
  pairRequest({
    v = 1,
    roomId,
    challengeId,
    nonceH,
    nonceV,
    hostPubSpki,
    viewerPubSpki,
    viewerLabel,
    pairTokenHmac
  }) {
    if (nonceH.byteLength !== 16 || nonceV.byteLength !== 16) {
      throw new Error("Nonces must be 16 bytes");
    }
    if (pairTokenHmac.byteLength !== 32) {
      throw new Error("pairTokenHmac must be 32 bytes");
    }
    return buildSigningTranscript("pair_request", [
      u8Bytes(v),
      utf8Bytes(roomId),
      utf8Bytes(challengeId),
      nonceH,
      nonceV,
      hostPubSpki,
      viewerPubSpki,
      utf8Bytes(viewerLabel),
      pairTokenHmac
    ]);
  },
  pairConfirm({ v = 1, roomId, challengeId, hostPubSpki, viewerPubSpki, sas6Digits }) {
    return buildSigningTranscript("pair_confirm", [
      u8Bytes(v),
      utf8Bytes(roomId),
      utf8Bytes(challengeId),
      hostPubSpki,
      viewerPubSpki,
      utf8Bytes(sas6Digits)
    ]);
  },
  sessionRequest({
    v = 1,
    roomId,
    challengeId,
    nonceH,
    nonceV,
    hostPubSpki,
    viewerPubSpki,
    viewerEphemEcdhSpki
  }) {
    if (nonceH.byteLength !== 16 || nonceV.byteLength !== 16) {
      throw new Error("Nonces must be 16 bytes");
    }
    return buildSigningTranscript("session_request", [
      u8Bytes(v),
      utf8Bytes(roomId),
      utf8Bytes(challengeId),
      nonceH,
      nonceV,
      hostPubSpki,
      viewerPubSpki,
      viewerEphemEcdhSpki
    ]);
  },
  sessionApproved({
    v = 1,
    roomId,
    sessionId,
    challengeId,
    nonceH,
    nonceV,
    hostPubSpki,
    viewerPubSpki,
    viewerEphemEcdhSpki,
    hostEphemEcdhSpki,
    dtlsFpSha256 = ""
  }) {
    if (nonceH.byteLength !== 16 || nonceV.byteLength !== 16) {
      throw new Error("Nonces must be 16 bytes");
    }
    return buildSigningTranscript("session_approved", [
      u8Bytes(v),
      utf8Bytes(roomId),
      utf8Bytes(sessionId),
      utf8Bytes(challengeId),
      nonceH,
      nonceV,
      hostPubSpki,
      viewerPubSpki,
      viewerEphemEcdhSpki,
      hostEphemEcdhSpki,
      utf8Bytes(dtlsFpSha256)
    ]);
  },
  webrtcSignal({ v = 1, sessionId, signalSeq, kind, payloadJson }) {
    return buildSigningTranscript("webrtc_signal", [
      u8Bytes(v),
      utf8Bytes(sessionId),
      u32BeBytes(signalSeq),
      utf8Bytes(kind),
      utf8Bytes(payloadJson)
    ]);
  },
  sessionEnd({ v = 1, sessionId, reasonCode, tsMs }) {
    return buildSigningTranscript("session_end", [
      u8Bytes(v),
      utf8Bytes(sessionId),
      utf8Bytes(reasonCode),
      u64BeBytes(tsMs)
    ]);
  },
  sasV1({ roomId, nonceH, nonceV, hostPubSpki, viewerPubSpki }) {
    return buildSigningTranscript("sas_v1", [
      utf8Bytes(roomId),
      nonceH,
      nonceV,
      hostPubSpki,
      viewerPubSpki
    ]);
  }
};

// proto/crypto-e2ee.mjs
var subtle = globalThis.crypto?.subtle;
if (!subtle) {
  throw new Error("WebCrypto (globalThis.crypto.subtle) is required");
}
var PROTO_VERSION = 1;
var DIR_H2V = 1;
var DIR_V2H = 2;
var AAD_BYTE_LENGTH = 14;
var GCM_TAG_BYTE_LENGTH = 16;
var MAX_WIRE_PACKET_BYTES = 524288;
var MAX_SAFE_SEQ = (1n << 48n) - 1n;
var ProtocolError = class extends Error {
  static {
    __name(this, "ProtocolError");
  }
  constructor(code, message) {
    super(message || code);
    this.name = "ProtocolError";
    this.code = code;
  }
};
function randomBytes(len) {
  const out = new Uint8Array(len);
  const maxChunk = 65536;
  for (let offset = 0; offset < len; offset += maxChunk) {
    const end = Math.min(len, offset + maxChunk);
    globalThis.crypto.getRandomValues(out.subarray(offset, end));
  }
  return out;
}
__name(randomBytes, "randomBytes");
function timingSafeEqualBytes(a, b) {
  if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array)) return false;
  if (a.byteLength !== b.byteLength) return false;
  let diff = 0;
  for (let i = 0; i < a.byteLength; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}
__name(timingSafeEqualBytes, "timingSafeEqualBytes");
async function generateIdentityKeyPair({ extractable = false } = {}) {
  return subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    extractable,
    ["sign", "verify"]
  );
}
__name(generateIdentityKeyPair, "generateIdentityKeyPair");
async function generateEphemeralEcdhKeyPair() {
  return subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" },
    false,
    ["deriveBits"]
  );
}
__name(generateEphemeralEcdhKeyPair, "generateEphemeralEcdhKeyPair");
async function exportPublicKeySpki(publicKey) {
  const buf = await subtle.exportKey("spki", publicKey);
  return new Uint8Array(buf);
}
__name(exportPublicKeySpki, "exportPublicKeySpki");
async function importEcdsaPublicKeySpki(spkiBytes) {
  return subtle.importKey(
    "spki",
    spkiBytes,
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["verify"]
  );
}
__name(importEcdsaPublicKeySpki, "importEcdsaPublicKeySpki");
async function importEcdhPublicKeySpki(spkiBytes) {
  return subtle.importKey(
    "spki",
    spkiBytes,
    { name: "ECDH", namedCurve: "P-256" },
    true,
    []
  );
}
__name(importEcdhPublicKeySpki, "importEcdhPublicKeySpki");
async function computePeerId(spkiBytes) {
  const digest = new Uint8Array(await subtle.digest("SHA-256", spkiBytes));
  return Array.from(digest.subarray(0, 16), (b) => b.toString(16).padStart(2, "0")).join("");
}
__name(computePeerId, "computePeerId");
async function signTranscript(privateKey, transcriptBytes) {
  const sig = await subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    privateKey,
    transcriptBytes
  );
  const sigBytes = new Uint8Array(sig);
  if (sigBytes.byteLength !== 64) {
    throw new Error(`Expected 64-byte IEEE P1363 signature, got ${sigBytes.byteLength}`);
  }
  return sigBytes;
}
__name(signTranscript, "signTranscript");
async function verifyTranscript(publicKey, transcriptBytes, signatureBytes) {
  if (!(signatureBytes instanceof Uint8Array) || signatureBytes.byteLength !== 64) {
    return false;
  }
  return subtle.verify(
    { name: "ECDSA", hash: "SHA-256" },
    publicKey,
    signatureBytes,
    transcriptBytes
  );
}
__name(verifyTranscript, "verifyTranscript");
async function computePairTokenHmac(pairSecretBytes, challengeId, hostPubSpki, viewerPubSpki) {
  const hmacKey = await subtle.importKey(
    "raw",
    pairSecretBytes,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const data = buildPairTokenHmacInput(challengeId, hostPubSpki, viewerPubSpki);
  return new Uint8Array(await subtle.sign("HMAC", hmacKey, data));
}
__name(computePairTokenHmac, "computePairTokenHmac");
async function computeSas6Digits({ roomId, nonceH, nonceV, hostPubSpki, viewerPubSpki }) {
  const transcript = TranscriptLayouts.sasV1({
    roomId,
    nonceH,
    nonceV,
    hostPubSpki,
    viewerPubSpki
  });
  const digest = new Uint8Array(await subtle.digest("SHA-256", transcript));
  const num = new DataView(digest.buffer).getUint32(0, false) % 1e6;
  return String(num).padStart(6, "0");
}
__name(computeSas6Digits, "computeSas6Digits");
async function deriveDirectionalMaterial(hkdfBaseKey, salt, infoStr) {
  const bits = await subtle.deriveBits(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt,
      info: utf8Bytes(infoStr)
    },
    hkdfBaseKey,
    36 * 8
    // 32-byte AES-256 key + 4-byte IV prefix
  );
  const okm = new Uint8Array(bits);
  const rawKey = okm.subarray(0, 32);
  const ivPrefix = okm.slice(32, 36);
  const aesKey = await subtle.importKey(
    "raw",
    rawKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
  rawKey.fill(0);
  return { aesKey, ivPrefix };
}
__name(deriveDirectionalMaterial, "deriveDirectionalMaterial");
async function deriveSessionKeys({
  myEphemPrivateKey,
  peerEphemPublicSpki,
  nonceH,
  nonceV,
  sessionId
}) {
  if (nonceH.byteLength !== 16 || nonceV.byteLength !== 16) {
    throw new Error("Session nonces must be 16 bytes each");
  }
  const peerPub = await importEcdhPublicKeySpki(peerEphemPublicSpki);
  const sharedBits = await subtle.deriveBits(
    { name: "ECDH", public: peerPub },
    myEphemPrivateKey,
    256
  );
  const sharedBytes = new Uint8Array(sharedBits);
  const hkdfBaseKey = await subtle.importKey("raw", sharedBytes, "HKDF", false, ["deriveBits"]);
  sharedBytes.fill(0);
  const salt = concatBytes(nonceH, nonceV);
  const h2v = await deriveDirectionalMaterial(hkdfBaseKey, salt, `alkobri-v1-h2v:${sessionId}`);
  const v2h = await deriveDirectionalMaterial(hkdfBaseKey, salt, `alkobri-v1-v2h:${sessionId}`);
  return { h2v, v2h };
}
__name(deriveSessionKeys, "deriveSessionKeys");
function buildPacketAad(dir, epoch, seqBig) {
  const aad = new Uint8Array(AAD_BYTE_LENGTH);
  const dv = new DataView(aad.buffer);
  dv.setUint8(0, PROTO_VERSION);
  dv.setUint8(1, dir);
  dv.setUint32(2, epoch, false);
  dv.setBigUint64(6, seqBig, false);
  return aad;
}
__name(buildPacketAad, "buildPacketAad");
function buildGcmIv(ivPrefix4, seqBig) {
  const iv = new Uint8Array(12);
  iv.set(ivPrefix4, 0);
  new DataView(iv.buffer).setBigUint64(4, seqBig, false);
  return iv;
}
__name(buildGcmIv, "buildGcmIv");
var SessionCipherEndpoint = class {
  static {
    __name(this, "SessionCipherEndpoint");
  }
  constructor({ role, keys }) {
    if (role !== "host" && role !== "viewer") {
      throw new Error("role must be 'host' or 'viewer'");
    }
    this.role = role;
    this.txDir = role === "host" ? DIR_H2V : DIR_V2H;
    this.rxDir = role === "host" ? DIR_V2H : DIR_H2V;
    this.txMat = role === "host" ? keys.h2v : keys.v2h;
    this.rxMat = role === "host" ? keys.v2h : keys.h2v;
    this.txEpoch = 1;
    this.txSeq = 0n;
    this.rxCurrentEpoch = 1;
    this.rxMaxSeq = -1n;
    this.rxWindow = 0n;
    this.lateAccepted = 0;
    this.replaysDropped = 0;
    this.destroyed = false;
  }
  advanceTxEpoch() {
    this._ensureAlive();
    if (this.txEpoch >= 4294967295) {
      throw new ProtocolError("E_HOST_STOPPED", "Transport epoch exhausted");
    }
    this.txEpoch += 1;
    return this.txEpoch;
  }
  async seal(plaintextBytes) {
    this._ensureAlive();
    if (!(plaintextBytes instanceof Uint8Array)) {
      throw new TypeError("plaintextBytes must be Uint8Array");
    }
    const wireLen = AAD_BYTE_LENGTH + plaintextBytes.byteLength + GCM_TAG_BYTE_LENGTH;
    if (wireLen > MAX_WIRE_PACKET_BYTES) {
      throw new ProtocolError("E_PAYLOAD_TOO_LARGE", `Wire packet ${wireLen} exceeds ${MAX_WIRE_PACKET_BYTES}`);
    }
    if (this.txSeq > MAX_SAFE_SEQ) {
      this.destroy();
      throw new ProtocolError("E_HOST_STOPPED", "Session sequence limit reached; re-key required");
    }
    const seq = this.txSeq;
    const epoch = this.txEpoch;
    const aad = buildPacketAad(this.txDir, epoch, seq);
    const iv = buildGcmIv(this.txMat.ivPrefix, seq);
    const encrypted = new Uint8Array(
      await subtle.encrypt(
        { name: "AES-GCM", iv, additionalData: aad, tagLength: 128 },
        this.txMat.aesKey,
        plaintextBytes
      )
    );
    this.txSeq += 1n;
    return concatBytes(aad, encrypted);
  }
  async open(wireBytes) {
    this._ensureAlive();
    if (!(wireBytes instanceof Uint8Array)) {
      throw new TypeError("wireBytes must be Uint8Array");
    }
    if (wireBytes.byteLength > MAX_WIRE_PACKET_BYTES) {
      throw new ProtocolError("E_PAYLOAD_TOO_LARGE", "Incoming packet exceeds max wire size");
    }
    if (wireBytes.byteLength < AAD_BYTE_LENGTH + GCM_TAG_BYTE_LENGTH) {
      throw new ProtocolError("E_SIG_INVALID", "Truncated encrypted packet");
    }
    const aad = wireBytes.subarray(0, AAD_BYTE_LENGTH);
    const dv = new DataView(aad.buffer, aad.byteOffset, aad.byteLength);
    const version = dv.getUint8(0);
    const dir = dv.getUint8(1);
    const pktEpoch = dv.getUint32(2, false);
    const pktSeq = dv.getBigUint64(6, false);
    if (version !== PROTO_VERSION) {
      throw new ProtocolError("E_PROTO_VERSION", `Unsupported wire version ${version}`);
    }
    if (dir !== this.rxDir) {
      throw new ProtocolError("E_SIG_INVALID", "Unexpected packet direction");
    }
    if (pktEpoch < this.rxCurrentEpoch) {
      throw new ProtocolError(
        "E_STALE_EPOCH",
        `Packet from retired transport epoch ${pktEpoch} < ${this.rxCurrentEpoch}`
      );
    }
    if (this.rxMaxSeq >= 0n && pktSeq <= this.rxMaxSeq) {
      const behind = this.rxMaxSeq - pktSeq;
      if (behind >= 64n || ((this.rxWindow >> behind) & 1n) === 1n) {
        this.replaysDropped += 1;
        throw new ProtocolError(
          "E_REPLAY_DETECTED",
          `Replay or too-old packet seq ${pktSeq} <= ${this.rxMaxSeq}`
        );
      }
    }
    const iv = buildGcmIv(this.rxMat.ivPrefix, pktSeq);
    const bodyAndTag = wireBytes.subarray(AAD_BYTE_LENGTH);
    let decryptedBuf;
    try {
      decryptedBuf = await subtle.decrypt(
        { name: "AES-GCM", iv, additionalData: aad, tagLength: 128 },
        this.rxMat.aesKey,
        bodyAndTag
      );
    } catch {
      throw new ProtocolError("E_SIG_INVALID", "AES-256-GCM authentication failed");
    }
    const epochAdvanced = pktEpoch > this.rxCurrentEpoch;
    const seqGap = this.rxMaxSeq >= 0n && pktSeq > this.rxMaxSeq + 1n;
    this.rxCurrentEpoch = pktEpoch;
    if (this.rxMaxSeq < 0n) {
      this.rxMaxSeq = pktSeq;
      this.rxWindow = 1n;
    } else if (pktSeq > this.rxMaxSeq) {
      const shift = pktSeq - this.rxMaxSeq;
      this.rxWindow = shift >= 64n ? 1n : ((this.rxWindow << shift) | 1n) & 0xffffffffffffffffn;
      this.rxMaxSeq = pktSeq;
    } else {
      this.rxWindow |= 1n << (this.rxMaxSeq - pktSeq);
      this.lateAccepted += 1;
    }
    return {
      plaintext: new Uint8Array(decryptedBuf),
      epoch: pktEpoch,
      seq: pktSeq,
      epochAdvanced,
      seqGap
    };
  }
  destroy() {
    if (this.destroyed) return;
    this.destroyed = true;
    this.txMat.ivPrefix.fill(0);
    this.rxMat.ivPrefix.fill(0);
    this.txMat = null;
    this.rxMat = null;
  }
  _ensureAlive() {
    if (this.destroyed) {
      throw new ProtocolError("E_HOST_STOPPED", "Session cipher has been destroyed");
    }
  }
};

// proto/wire-frames.mjs
var textDecoder = new TextDecoder("utf-8", { fatal: true });
var MSG_TYPE = {
  SCREEN_META: 1,
  FRAME_TILES: 2,
  CURSOR_POS: 3,
  PING: 4,
  PONG: 5,
  INPUT_ACK: 6,
  INPUT_CMD: 16
};
var INPUT_ACK_STATUS = {
  OK: 0,
  OUT_OF_BOUNDS: 1,
  RATE_LIMITED: 2,
  BLOCKED_BY_UIPI: 3,
  DESKTOP_UNAVAILABLE: 4,
  PARTIAL_ROLLED_BACK: 5,
  PARTIAL_RELEASE_PENDING: 6
};
var ALLOWED_KEY_CODES = /* @__PURE__ */ new Set([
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
  ...Array.from({ length: 10 }, (_, i) => `Digit${i}`)
]);
var ALLOWED_MODS = /* @__PURE__ */ new Set(["ctrl", "alt", "shift", "win"]);
var ALLOWED_BUTTONS = /* @__PURE__ */ new Set(["left", "right", "middle"]);
function decodeScreenMeta(bytes) {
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
    codec: v.getUint8(20)
  };
}
__name(decodeScreenMeta, "decodeScreenMeta");
function decodeFrameTilesChunk(bytes) {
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
    tiles
  };
}
__name(decodeFrameTilesChunk, "decodeFrameTilesChunk");
function decodeCursorPos(bytes) {
  if (bytes.byteLength !== 6 || bytes[0] !== MSG_TYPE.CURSOR_POS) {
    throw new Error("Invalid CURSOR_POS");
  }
  const v = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  return {
    type: MSG_TYPE.CURSOR_POS,
    x: v.getUint16(1, false),
    y: v.getUint16(3, false),
    visible: v.getUint8(5) === 1
  };
}
__name(decodeCursorPos, "decodeCursorPos");
function encodePing(tsMs) {
  const out = new Uint8Array(9);
  const v = new DataView(out.buffer);
  v.setUint8(0, MSG_TYPE.PING);
  v.setBigUint64(1, BigInt(tsMs), false);
  return out;
}
__name(encodePing, "encodePing");
function decodePong(bytes) {
  if (bytes.byteLength !== 13 || bytes[0] !== MSG_TYPE.PONG) {
    throw new Error("Invalid PONG");
  }
  const v = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  return {
    type: MSG_TYPE.PONG,
    echoTsMs: Number(v.getBigUint64(1, false)),
    hostQueueDepth: v.getUint32(9, false)
  };
}
__name(decodePong, "decodePong");
function decodeInputAck(bytes) {
  if (bytes.byteLength !== 10 || bytes[0] !== MSG_TYPE.INPUT_ACK) {
    throw new Error("Invalid INPUT_ACK");
  }
  const v = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  return {
    type: MSG_TYPE.INPUT_ACK,
    cmdId: v.getUint32(1, false),
    status: v.getUint8(5),
    insertedCount: v.getUint16(6, false),
    expectedCount: v.getUint16(8, false)
  };
}
__name(decodeInputAck, "decodeInputAck");
function validateAtomicInputCommand(cmd, screenBounds = null) {
  if (!cmd || typeof cmd !== "object") {
    throw new Error("Input command must be an object");
  }
  if (!Number.isInteger(cmd.cmd_id) || cmd.cmd_id < 0 || cmd.cmd_id > 4294967295) {
    throw new Error("Invalid cmd_id");
  }
  if (cmd.op === "key_down" || cmd.op === "key_up" || cmd.op === "mouse_down" || cmd.op === "mouse_up") {
    throw new Error(`Forbidden non-atomic input op: ${cmd.op}`);
  }
  const checkCoord = /* @__PURE__ */ __name((x, y) => {
    if (!Number.isInteger(x) || !Number.isInteger(y) || x < 0 || y < 0 || x > 65535 || y > 65535) {
      return false;
    }
    if (screenBounds && (x >= screenBounds.captureW || y >= screenBounds.captureH)) {
      return false;
    }
    return true;
  }, "checkCoord");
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
__name(validateAtomicInputCommand, "validateAtomicInputCommand");
var BATCH_LIMITS = { maxSteps: 24, maxStepWaitMs: 500, maxTotalWaitMs: 2000 };
function checkBatchCoord(x, y, screenBounds) {
  if (!Number.isInteger(x) || !Number.isInteger(y) || x < 0 || y < 0 || x > 65535 || y > 65535) {
    return false;
  }
  if (screenBounds && (x >= screenBounds.captureW || y >= screenBounds.captureH)) {
    return false;
  }
  return true;
}
__name(checkBatchCoord, "checkBatchCoord");
// input_batch: bounded timed step sequences executed on the host with real waits.
function validateInputBatchCommand(cmd, screenBounds = null) {
  if (!cmd || typeof cmd !== "object") {
    throw new Error("Input command must be an object");
  }
  if (!Number.isInteger(cmd.cmd_id) || cmd.cmd_id < 0 || cmd.cmd_id > 4294967295) {
    throw new Error("Invalid cmd_id");
  }
  if (!Array.isArray(cmd.steps) || cmd.steps.length === 0 || cmd.steps.length > BATCH_LIMITS.maxSteps) {
    throw new Error(`input_batch steps must be 1..${BATCH_LIMITS.maxSteps}`);
  }
  let totalWait = 0;
  const pressed = /* @__PURE__ */ new Set();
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
      if (step.x !== void 0 && !checkBatchCoord(step.x, step.y, screenBounds)) {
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
__name(validateInputBatchCommand, "validateInputBatchCommand");
function encodeInputCommand(cmd) {
  if (cmd && cmd.op === "input_batch") {
    validateInputBatchCommand(cmd);
  } else {
    validateAtomicInputCommand(cmd);
  }
  const jsonBytes = utf8Bytes(JSON.stringify(cmd));
  return concatBytes(new Uint8Array([MSG_TYPE.INPUT_CMD]), jsonBytes);
}
__name(encodeInputCommand, "encodeInputCommand");

// proto/agent-client.mjs
var AutomatedAssistantClient = class _AutomatedAssistantClient {
  static {
    __name(this, "AutomatedAssistantClient");
  }
  constructor({ identityKeyPair, viewerPubSpkiBytes, label = "Al-Kobri Automated Assistant" }) {
    this.identityKeyPair = identityKeyPair;
    this.viewerPubSpkiBytes = viewerPubSpkiBytes;
    this.label = label;
    this.pinnedHosts = /* @__PURE__ */ new Map();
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
      cursor: { x: 0, y: 0, visible: true }
    };
    this._nextCmdId = 1;
    this._txSignalSeq = 1;
    this._rxSignalSeq = 0;
    this._pendingAcks = /* @__PURE__ */ new Map();
    this._pendingFs = /* @__PURE__ */ new Map();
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
    return new _AutomatedAssistantClient({
      identityKeyPair: kp,
      viewerPubSpkiBytes: spki,
      label
    });
  }
  attachSocket(socketAdapter) {
    this.socket = socketAdapter;
    this.binarySenderOverride = null;
    this._setState("CONNECTED_SIGNALING");
  }
  async pair({ roomId, pairSecretB64, expectedHostPeerId = null }) {
    if (!this.socket) throw new Error("Socket not attached");
    const pairSecretBytes = base64urlDecode(pairSecretB64);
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
      pairTokenHmac: hmac
    });
    const sig = await signTranscript(this.identityKeyPair.privateKey, reqTranscript);
    this.lastSas6Digits = await computeSas6Digits({
      roomId,
      nonceH,
      nonceV,
      hostPubSpki: hostSpkiBytes,
      viewerPubSpki: this.viewerPubSpkiBytes
    });
    this._setState("AWAITING_HOST_PAIR_APPROVAL");
    const confirmPromise = this._waitForMessage(["pair_confirm"], 7e4);
    this.socket.sendJson({
      type: "pair_request",
      v: 1,
      challenge_id: challengeMsg.challenge_id,
      nonce_v: base64urlEncode(nonceV),
      viewer_label: this.label,
      pair_token_hmac: base64urlEncode(hmac),
      sig: base64urlEncode(sig)
    });
    const confirmMsg = await confirmPromise;
    const hostPub = await importEcdsaPublicKeySpki(hostSpkiBytes);
    const confirmTranscript = TranscriptLayouts.pairConfirm({
      v: 1,
      roomId,
      challengeId: challengeMsg.challenge_id,
      hostPubSpki: hostSpkiBytes,
      viewerPubSpki: this.viewerPubSpkiBytes,
      sas6Digits: confirmMsg.sas_6digits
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
      viewerEphemEcdhSpki: viewerEphemSpki
    });
    const sig = await signTranscript(this.identityKeyPair.privateKey, reqTranscript);
    this._setState("AWAITING_HOST_SESSION_APPROVAL");
    const approvedPromise = this._waitForMessage(["session_approved"], 7e4);
    this.socket.sendJson({
      type: "session_request",
      v: 1,
      challenge_id: challengeMsg.challenge_id,
      nonce_v: base64urlEncode(nonceV),
      viewer_ephem_ecdh_spki: base64urlEncode(viewerEphemSpki),
      sig: base64urlEncode(sig)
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
      dtlsFpSha256: approvedMsg.dtls_fp_sha256 || ""
    });
    if (!await verifyTranscript(hostPub, approvedTranscript, base64urlDecode(approvedMsg.sig))) {
      throw new ProtocolError("E_SIG_INVALID", "Invalid session_approved signature");
    }
    const keys = await deriveSessionKeys({
      myEphemPrivateKey: ephem.privateKey,
      peerEphemPublicSpki: hostEphemSpki,
      nonceH,
      nonceV,
      sessionId: approvedMsg.session_id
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
      hostDtlsFpSha256: this.hostDtlsFpSha256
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
      payloadJson
    });
    const sig = await signTranscript(this.identityKeyPair.privateKey, transcript);
    this.socket.sendJson({
      type: "webrtc_signal",
      v: 1,
      session_id: this.sessionId,
      signal_seq: signalSeq,
      kind,
      payload_json: payloadJson,
      sig: base64urlEncode(sig)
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
        payloadJson: msg.payload_json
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
        codec: meta.codec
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
    } else if (type === 33) {
      // MSG_FS_RESULT (0x21): bg-fs background-ops reply (fs-codec / host-win BgFrames)
      const fsReqId = new DataView(plaintext.buffer, plaintext.byteOffset, plaintext.byteLength).getUint32(1, false);
      const fsPending = this._pendingFs.get(fsReqId);
      if (fsPending) {
        this._pendingFs.delete(fsReqId);
        fsPending.resolve(plaintext);
      }
    }
    if (epochAdvanced && seqGap) {
      this.requestKeyframe().catch(() => {
      });
    }
  }
  waitForNextFrame(timeoutMs = 5e3) {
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
        resolve: /* @__PURE__ */ __name((frameId) => {
          clearTimeout(timer);
          resolve(frameId);
        }, "resolve")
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
      button
    });
  }
  async wheel(x, y, dy, dx = 0) {
    return this._sendCommandAndWaitAck({ op: "mouse_wheel", x, y, dy, dx });
  }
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
  switchTransportEpoch(newBinarySender = void 0) {
    this._ensureActive();
    const ep = this.cipher.advanceTxEpoch();
    if (newBinarySender !== void 0) {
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
      tsMs: nowMs
    });
    const sig = await signTranscript(this.identityKeyPair.privateKey, transcript);
    this.socket.sendJson({
      type: "session_end",
      v: 1,
      session_id: sid,
      reason_code: "VIEWER_CLOSED",
      ts_ms: nowMs,
      sig: base64urlEncode(sig)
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
      viewer_label: this.label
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
      expiresAtMs: ch.expires_at_ms
    });
    if (!await verifyTranscript(hostPub, transcript, base64urlDecode(ch.sig))) {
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
      }, 1e4);
      this._pendingAcks.set(cmdId, {
        resolve: /* @__PURE__ */ __name((a) => {
          clearTimeout(timer);
          resolve(a);
        }, "resolve"),
        reject: /* @__PURE__ */ __name((e) => {
          clearTimeout(timer);
          reject(e);
        }, "reject")
      });
    });
    const sealed = await this.cipher.seal(encoded);
    this._sendEncryptedWire(sealed);
    return ackPromise;
  }
  // Send one FS background-ops request frame (0x20; codec section proto/fs-codec.mjs,
  // C# mirror host-win/src/BgFrames.cs) and wait for its 0x21 result frame.
  async sendFsRequest(innerFrame, timeoutMs = 3e4) {
    this._ensureActive();
    if (!(innerFrame instanceof Uint8Array) || innerFrame.length < 10 || innerFrame[0] !== 32) {
      throw new ProtocolError("E_PROTOCOL", "sendFsRequest expects a complete FS request frame");
    }
    const fsReqId = new DataView(innerFrame.buffer, innerFrame.byteOffset, innerFrame.byteLength).getUint32(1, false);
    const resultPromise = new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this._pendingFs.delete(fsReqId);
        reject(new ProtocolError("E_TIMEOUT", `No FS_RESULT for req ${fsReqId} within ${timeoutMs}ms`));
      }, timeoutMs);
      this._pendingFs.set(fsReqId, {
        resolve: /* @__PURE__ */ __name((p) => {
          clearTimeout(timer);
          resolve(p);
        }, "resolve"),
        reject: /* @__PURE__ */ __name((e) => {
          clearTimeout(timer);
          reject(e);
        }, "reject")
      });
    });
    const sealedFs = await this.cipher.seal(innerFrame);
    this._sendEncryptedWire(sealedFs);
    return resultPromise;
  }
  // Every wait is bounded so a silent peer can never hang the controller forever.
  // Pair/session waits use 70s because the host's local consent dialog can stay open for 45s.
  _waitForMessage(types, timeoutMs = 2e4) {
    return new Promise((resolve, reject) => {
      const entry = {
        types,
        resolve: /* @__PURE__ */ __name((m) => {
          clearTimeout(timer);
          resolve(m);
        }, "resolve"),
        reject: /* @__PURE__ */ __name((e) => {
          clearTimeout(timer);
          reject(e);
        }, "reject")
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
};

// proto/fs-codec.mjs
// ALKOBRI background mode: inner frame codec for file jobs (PROTOTYPE, reference model).
// Frames travel INSIDE the existing E2EE packet (proto v1). New inner types only; 0x01-0x06 and 0x10 untouched.
//
// FS_REQUEST  = [0x20][reqId:u32 BE][op:u8][metaLen:u32 BE][meta JSON utf8][payload bytes...]
// FS_RESULT   = [0x21][reqId:u32 BE][status:u8][metaLen:u32 BE][meta JSON utf8][payload bytes...]
const MSG_FS_REQUEST = 0x20;
const MSG_FS_RESULT = 0x21;

// The whole encrypted packet is capped at 524288 bytes (MAX_WIRE_PACKET_BYTES in proto/crypto-e2ee.mjs).
// AAD 14 + GCM tag 16 are known; keep a generous margin for any outer framing we have not verified.
const WIRE_PACKET_CAP = 524288;
const INNER_FRAME_MAX = 458752; // 448 KiB: leaves 64 KiB for AAD, tag and unverified overhead
const HEADER_LEN = 10;
const MAX_META_BYTES = 8192;
const CHUNK_PAYLOAD_MAX = 262144; // 256 KiB of file bytes per frame (well under INNER_FRAME_MAX)

const OP = { LIST: 1, STAT: 2, READ: 3, PUT: 4 };
// No delete, move, rename, exec or shell ops exist. Adding one is a protocol change, not a config flag.
const OP_NAMES = Object.fromEntries(Object.entries(OP).map(([k, v]) => [v, k]));

const STATUS = {
  OK: 0, BAD_FRAME: 1, BAD_PATH: 2, NOT_FOUND: 3, EXISTS: 4, CONFLICT: 5,
  TOO_LARGE: 6, HASH_MISMATCH: 7, DISABLED: 8, UNKNOWN_OP: 9, IO_ERROR: 10, BUSY: 11,
};

class CodecError extends Error {
  constructor(code, message) { super(message); this.code = code; }
}

const fsEnc = new TextEncoder();
const fsDec = new TextDecoder("utf-8", { fatal: true });

function build(type, reqId, code, meta, payload) {
  const metaBytes = fsEnc.encode(JSON.stringify(meta ?? {}));
  if (metaBytes.length > MAX_META_BYTES) throw new CodecError("E_META_TOO_LARGE", "meta too large");
  const p = payload ?? new Uint8Array(0);
  const total = HEADER_LEN + metaBytes.length + p.length;
  if (total > INNER_FRAME_MAX) throw new CodecError("E_FRAME_TOO_LARGE", `frame ${total} > ${INNER_FRAME_MAX}`);
  const out = new Uint8Array(total);
  const v = new DataView(out.buffer);
  v.setUint8(0, type);
  v.setUint32(1, reqId >>> 0, false);
  v.setUint8(5, code);
  v.setUint32(6, metaBytes.length, false);
  out.set(metaBytes, HEADER_LEN);
  out.set(p, HEADER_LEN + metaBytes.length);
  return out;
}

const encodeRequest = (reqId, op, meta, payload) => build(MSG_FS_REQUEST, reqId, op, meta, payload);
const encodeResult = (reqId, status, meta, payload) => build(MSG_FS_RESULT, reqId, status, meta, payload);

function decodeFrame(bytes) {
  if (!(bytes instanceof Uint8Array)) throw new CodecError("E_BAD_FRAME", "not bytes");
  if (bytes.length < HEADER_LEN) throw new CodecError("E_BAD_FRAME", "short frame");
  if (bytes.length > INNER_FRAME_MAX) throw new CodecError("E_FRAME_TOO_LARGE", "frame too large");
  const v = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const type = v.getUint8(0);
  if (type !== MSG_FS_REQUEST && type !== MSG_FS_RESULT) throw new CodecError("E_BAD_FRAME", "unknown type");
  const reqId = v.getUint32(1, false);
  const code = v.getUint8(5);
  const metaLen = v.getUint32(6, false);
  if (metaLen > MAX_META_BYTES || HEADER_LEN + metaLen > bytes.length) throw new CodecError("E_BAD_FRAME", "bad meta length");
  let meta;
  try { meta = JSON.parse(fsDec.decode(bytes.subarray(HEADER_LEN, HEADER_LEN + metaLen))); }
  catch { throw new CodecError("E_BAD_FRAME", "meta not valid JSON/UTF-8"); }
  if (meta === null || typeof meta !== "object" || Array.isArray(meta)) throw new CodecError("E_BAD_FRAME", "meta must be an object");
  return { type, reqId, code, meta, payload: bytes.subarray(HEADER_LEN + metaLen) };
}

// proto/fs-job-core.mjs
// Keeper-side file job logic: buffers a signed controller upload in the DO, then
// builds the engine PUT frames and folds their results. Pure JS, no workerd or
// node imports; the keeper routes (keeper-index-fs.patch) and the node tests
// both drive this module.

const STATUS_NAMES = Object.fromEntries(Object.entries(STATUS).map(([k, v]) => [v, k]));

// The worker body cap on signed commands is 64 KB; one part is at most 32 KiB raw
// (well under the cap as base64 JSON). The controller must respect this.
const KEEPER_PART_MAX = 32768;

// Upper bound for a file buffered inside the DO (worker memory bound).
const KEEPER_JOB_MAX_BYTES = 5 * 1024 * 1024;

const HEX64 = /^[0-9a-f]{64}$/;
const UPLOAD_ID = /^[A-Za-z0-9_-]{8,64}$/;
let jobCounter = 0;

class FsJobError extends Error {
  constructor(code, message) {
    super(message);
    this.name = "FsJobError";
    this.code = code; // E_INVALID | E_ORDER | E_TOO_LARGE
  }
}

class FsJobBuilder {
  // meta: { path, mode, size, sha256, baseSha256? } as the controller declared them.
  constructor({ path, mode, size, sha256, baseSha256, uploadId }) {
    if (typeof path !== "string" || path.length === 0) throw new FsJobError("E_INVALID", "path required");
    if (mode !== "create" && mode !== "edit" && mode !== "output") {
      throw new FsJobError("E_INVALID", "mode must be create, edit or output");
    }
    if (!Number.isInteger(size) || size < 0 || size > KEEPER_JOB_MAX_BYTES) {
      throw new FsJobError("E_TOO_LARGE", `size must be 0..${KEEPER_JOB_MAX_BYTES}`);
    }
    if (typeof sha256 !== "string" || !HEX64.test(sha256)) throw new FsJobError("E_INVALID", "sha256 must be 64 lowercase hex");
    if (mode === "edit") {
      if (typeof baseSha256 !== "string" || !HEX64.test(baseSha256)) {
        throw new FsJobError("E_INVALID", "edit mode requires baseSha256 (sha256 of the file being replaced)");
      }
    } else if (baseSha256 !== undefined && (typeof baseSha256 !== "string" || !HEX64.test(baseSha256))) {
      throw new FsJobError("E_INVALID", "baseSha256 must be 64 lowercase hex when given");
    }
    this.path = path;
    this.mode = mode;
    this.size = size;
    this.sha256 = sha256;
    this.baseSha256 = mode === "edit" ? baseSha256 : (baseSha256 !== undefined ? baseSha256 : undefined);
    if (uploadId === undefined) {
      jobCounter += 1;
      uploadId = "kp_" + Date.now().toString(36) + "_" + jobCounter.toString(36);
    }
    if (!UPLOAD_ID.test(uploadId)) throw new FsJobError("E_INVALID", "uploadId must be 8-64 [A-Za-z0-9_-]");
    this.uploadId = uploadId;
    this.buf = new Uint8Array(size);
    this.received = 0;
  }

  // Sequential parts only: offset must equal bytes received so far.
  addPart(offset, bytes) {
    if (!Number.isInteger(offset) || offset !== this.received) {
      throw new FsJobError("E_ORDER", `parts must arrive in order; expected offset ${this.received}, got ${offset}`);
    }
    if (!(bytes instanceof Uint8Array) || bytes.length === 0 || bytes.length > KEEPER_PART_MAX) {
      throw new FsJobError("E_INVALID", `part must be 1..${KEEPER_PART_MAX} bytes`);
    }
    if (this.received + bytes.length > this.size) {
      throw new FsJobError("E_TOO_LARGE", "parts exceed declared size");
    }
    this.buf.set(bytes, this.received);
    this.received += bytes.length;
    return { received: this.received, done: this.received === this.size };
  }

  complete() {
    return this.received === this.size;
  }

  // Engine chunking: total = max(1, ceil(size / 256 KiB)), one PUT frame per chunk.
  // Returns [{ reqId, bytes }] starting at reqIdStart.
  buildFrames(reqIdStart) {
    if (!this.complete()) throw new FsJobError("E_ORDER", `incomplete: ${this.received}/${this.size} bytes`);
    const total = Math.max(1, Math.ceil(this.size / CHUNK_PAYLOAD_MAX));
    const frames = [];
    for (let seq = 0; seq < total; seq++) {
      const start = seq * CHUNK_PAYLOAD_MAX;
      const end = Math.min(this.size, start + CHUNK_PAYLOAD_MAX);
      const meta = {
        path: this.path,
        mode: this.mode,
        uploadId: this.uploadId,
        seq,
        total,
        size: this.size,
        sha256: this.sha256,
      };
      if (this.baseSha256 !== undefined) meta.baseSha256 = this.baseSha256;
      frames.push({ reqId: reqIdStart + seq, bytes: encodeRequest(reqIdStart + seq, OP.PUT, meta, this.buf.subarray(start, end)) });
    }
    return frames;
  }
}

// READ / LIST / STAT request frames (small, single frame each).
const buildListFrame = (reqId, path = "") => encodeRequest(reqId, OP.LIST, { path }, null);
const buildStatFrame = (reqId, path) => encodeRequest(reqId, OP.STAT, { path }, null);
const buildReadFrame = (reqId, path, offset, length) =>
  encodeRequest(reqId, OP.READ, { path, offset, length }, null);

// Fold one engine result frame into a plain object for the JSON reply.
function foldResult(frameBytes) {
  const f = decodeFrame(frameBytes);
  return {
    reqId: f.reqId,
    status: f.code,
    statusName: STATUS_NAMES[f.code] || "UNKNOWN",
    meta: f.meta,
    payload: f.payload.length > 0 ? f.payload : null,
  };
}

// src/index.mjs
var enc = new TextEncoder();
var b64 = /* @__PURE__ */ __name((u8) => {
  let s = "";
  for (const c of u8) s += String.fromCharCode(c);
  return btoa(s);
}, "b64");
var unb64 = /* @__PURE__ */ __name((s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0)), "unb64");
var hex = /* @__PURE__ */ __name((u8) => [...u8].map((x) => x.toString(16).padStart(2, "0")).join(""), "hex");
async function hmacHex(secret, msg) {
  const k = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return hex(new Uint8Array(await crypto.subtle.sign("HMAC", k, enc.encode(msg))));
}
__name(hmacHex, "hmacHex");
async function sha256Hex(s) {
  return hex(new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(s))));
}
__name(sha256Hex, "sha256Hex");
function ctEq(a, b) {
  a = String(a || "");
  b = String(b || "");
  let d = a.length ^ b.length;
  for (let i = 0; i < b.length; i++) d |= (a.charCodeAt(i) || 0) ^ b.charCodeAt(i);
  return d === 0;
}
__name(ctEq, "ctEq");
function fsBad(msg) {
  const e = new Error(msg);
  e.code = "E_INVALID";
  return e;
}
__name(fsBad, "fsBad");
var index_default = {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === "/health") return Response.json({ ok: true, service: "alkobri-keeper" });
    if (request.method !== "POST" || !env.KEEPER_CMD_SECRET || !env.KEEPER_IDENTITY_JWK) return new Response("Not Found", { status: 404 });
    const stub = env.KEEPER.get(env.KEEPER.idFromName("keeper-singleton"));
    return stub.fetch(request);
  }
};
var Keeper = class extends DurableObject {
  static {
    __name(this, "Keeper");
  }
  constructor(ctx, env) {
    super(ctx, env);
    this.agent = null;
    this.ws = null;
    this.hb = null;
    this.tiles = /* @__PURE__ */ new Map();
    this.meta = null;
    this.bootAt = (/* @__PURE__ */ new Date()).toISOString();
    this.fsJob = null;
    this.fsReqNext = 1;
    this.events = [];
    this.evSeq = 0;
    this.lastSeq = null;
    this.sessionSince = null;
  }
  ev(kind, extra = {}) {
    this.events.push({ n: ++this.evSeq, at: (/* @__PURE__ */ new Date()).toISOString(), kind, ...extra });
    if (this.events.length > 300) this.events.shift();
  }
  async init() {
    if (this.agent) return;
    const jwk = JSON.parse(this.env.KEEPER_IDENTITY_JWK);
    const pubJwk = { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y, ext: true };
    const privateKey = await crypto.subtle.importKey("jwk", jwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
    const publicKey = await crypto.subtle.importKey("jwk", pubJwk, { name: "ECDSA", namedCurve: "P-256" }, true, ["verify"]);
    const spki = await exportPublicKeySpki(publicKey);
    const agent = new AutomatedAssistantClient({ identityKeyPair: { privateKey, publicKey }, viewerPubSpkiBytes: spki, label: "Instinct Assistant (cloud keeper)" });
    const pins = await this.ctx.storage.get("pins") || {};
    for (const [room, h] of Object.entries(pins)) agent.pinnedHosts.set(room, { hostPeerId: h.hostPeerId, hostPubSpkiBytes: unb64(h.spki) });
    agent.onFrameUpdate = (e) => this.onFrame(e);
    this.agent = agent;
    this.pins = pins;
  }
  onFrame(e) {
    if (e.kind === "meta") {
      this.meta = { ...e.meta };
      this.tiles.clear();
      if (!this.firstFrame) {
        this.firstFrame = true;
        this.ev("FIRST_FRAME_RECEIVED");
      }
    } else if (e.kind === "tiles") {
      for (const t of e.chunk.tiles) this.tiles.set(t.x + "," + t.y, { x: t.x, y: t.y, w: t.w, h: t.h, data: t.data });
      if (!this.firstFrame) {
        this.firstFrame = true;
        this.ev("FIRST_FRAME_RECEIVED");
      }
    }
  }
  stopHb() {
    if (this.hb) {
      clearInterval(this.hb);
      this.hb = null;
    }
  }
  teardown(reason) {
    this.stopHb();
    try {
      if (this.agent && this.agent.state === "ACTIVE_SESSION") this.agent._teardownSession(reason);
    } catch {
    }
    this.tiles.clear();
    this.meta = null;
    this.firstFrame = false;
    this.ev("SESSION_ENDED", { reason });
  }
  async connect(roomId) {
    await this.init();
    if (this.ws) {
      const old = this.ws;
      this.ws = null;
      try {
        old.close();
      } catch {
      }
    }
    const base = (this.env.RELAY_URL || "").replace(/\/+$/, "");
    const path = `/ws/room/${encodeURIComponent(roomId)}?role=viewer&v=1`;
    const headers = { Upgrade: "websocket", "Sec-WebSocket-Protocol": "alkobri.v1, tok." + this.env.RELAY_TOKEN };
    const resp = this.env.RELAY ? await this.env.RELAY.fetch("https://relay.internal" + path, { headers }) : await fetch(base.replace(/^ws/, "http") + path, { headers });
    const ws = resp.webSocket;
    if (!ws) throw new Error("relay refused upgrade (" + resp.status + ")");
    ws.accept();
    this.ws = ws;
    this.roomId = roomId;
    this.agent.attachSocket({ sendJson: /* @__PURE__ */ __name((o) => ws.readyState === 1 && ws.send(JSON.stringify(o)), "sendJson"), sendBinary: /* @__PURE__ */ __name((b) => ws.readyState === 1 && ws.send(b), "sendBinary"), close: /* @__PURE__ */ __name(() => {
      try {
        ws.close();
      } catch {
      }
    }, "close") });
    ws.addEventListener("message", (e) => {
      if (this.ws !== ws) return;
      if (typeof e.data === "string") {
        try {
          const j = JSON.parse(e.data);
          if (j && j.type === "error") this.ev("RELAY_ERROR_FRAME", { code: String(j.code).slice(0, 40), retryAfterMs: j.retry_after_ms });
        } catch {
        }
      }
      const p = typeof e.data === "string" ? this.agent.onSignalingMessage(JSON.parse(e.data)) : this.agent.onEncryptedFrame(new Uint8Array(e.data));
      p.catch((er) => { this.rxErrors = (this.rxErrors || 0) + 1; this.lastRxErrorAt = Date.now(); this.ev("RX_ERROR", { msg: String(er.message).slice(0, 120) }); }).finally(() => {
        if (this.hb && this.agent.state !== "ACTIVE_SESSION") this.teardown("HOST_ENDED");
      });
    });
    ws.addEventListener("close", () => {
      if (this.ws !== ws) {
        this.ev("STALE_SOCKET_CLOSE_IGNORED");
        return;
      }
      this.ev("RELAY_SOCKET_CLOSED");
      this.teardown("NETWORK_LOST");
      this.ws = null;
    });
    ws.addEventListener("error", () => {
      if (this.ws === ws) this.ev("RELAY_SOCKET_ERROR");
    });
    this.ev("CONNECTED", { roomId });
  }
  startHb() {
    this.stopHb();
    this.hb = setInterval(() => {
      if (this.agent.state !== "ACTIVE_SESSION") return this.teardown("NOT_ACTIVE");
      this.agent.sendPing().catch(() => this.teardown("PING_FAILED"));
    }, 1e3);
  }
  bad(m) {
    const e = new Error(m);
    e.code = "BAD_ARGS";
    return e;
  }
  pt(x, y) {
    if (!Number.isInteger(x) || !Number.isInteger(y) || x < 0 || y < 0) throw this.bad("x,y must be non-negative integers");
    const m = this.meta;
    if (!m) throw this.bad("no screen metadata yet; cannot bounds-check");
    if (x >= m.captureW || y >= m.captureH) throw this.bad("coordinate outside captured screen");
    return [x, y];
  }
  wh(v) {
    if (!Number.isInteger(v) || v < -2400 || v > 2400) throw this.bad("wheel delta must be an integer in -2400..2400");
    return v;
  }
  mapBatchSteps(steps) {
    if (!Array.isArray(steps) || steps.length === 0) throw this.bad("batch needs a non-empty steps array");
    if (steps.length > 24) throw this.bad("batch max 24 steps");
    return steps.map((s) => {
      if (!s || typeof s !== "object") throw this.bad("batch step must be an object");
      switch (s.op) {
        case "wait": {
          const ms = s.ms;
          if (!Number.isInteger(ms) || ms < 0 || ms > 500) throw this.bad("wait ms 0..500");
          return { op: "wait", ms };
        }
        case "mouse_button": {
          const btn = s.button || "left";
          if (btn !== "left" && btn !== "right") throw this.bad("mouse_button button");
          if (typeof s.down !== "boolean") throw this.bad("mouse_button down must be boolean");
          const st = { op: "mouse_button", button: btn, down: s.down };
          if (s.x !== void 0) { const [x, y] = this.pt(s.x, s.y); st.x = x; st.y = y; }
          return st;
        }
        case "mouse_move":
        case "mouse_click":
        case "mouse_wheel": {
          const [x, y] = this.pt(s.x, s.y);
          const st = { ...s, x, y };
          if (s.op === "mouse_wheel") { st.dy = this.wh(s.dy ?? 0); st.dx = this.wh(s.dx ?? 0); }
          return st;
        }
        case "mouse_drag": {
          const [fx, fy] = this.pt(s.from_x, s.from_y), [tx, ty] = this.pt(s.to_x, s.to_y);
          return { ...s, from_x: fx, from_y: fy, to_x: tx, to_y: ty };
        }
        case "key_chord":
        case "text_type":
        case "request_keyframe":
          return { ...s };
        default:
          throw this.bad("unsupported batch step op: " + s.op);
      }
    });
  }
  active() {
    return this.agent && this.agent.state === "ACTIVE_SESSION";
  }
  async fetch(request) {
    const url = new URL(request.url);
    const bodyText = await request.text();
    if (bodyText.length > 65536) return new Response("Not Found", { status: 404 });
    const seq = request.headers.get("x-seq"), ts = request.headers.get("x-ts"), sig = request.headers.get("x-sig");
    const want = await hmacHex(this.env.KEEPER_CMD_SECRET, `${seq}.${ts}.${url.pathname}.${await sha256Hex(bodyText)}`);
    if (!sig || !ctEq(sig, want)) return new Response("Not Found", { status: 404 });
    if (!Number.isInteger(Number(seq)) || Math.abs(Date.now() - Number(ts)) > 6e4) return new Response("Not Found", { status: 404 });
    if (this.lastSeq === null) this.lastSeq = await this.ctx.storage.get("lastSeq") || 0;
    if (Number(seq) <= this.lastSeq) {
      this.ev("REPLAY_REFUSED");
      return new Response("Not Found", { status: 404 });
    }
    this.lastSeq = Number(seq);
    await this.ctx.storage.put("lastSeq", this.lastSeq);
    let b = {};
    try {
      b = bodyText ? JSON.parse(bodyText) : {};
    } catch {
      return Response.json({ ok: false, error: "bad json" }, { status: 400 });
    }
    try {
      return Response.json(await this.route(url.pathname, b));
    } catch (e) {
      this.ev("CMD_ERROR", { path: url.pathname, msg: String(e.message).slice(0, 120) });
      return Response.json({ ok: false, code: e.code || "ERROR", error: e.message }, { status: 500 });
    }
  }
  nextFsReq(count = 1) {
    const id = this.fsReqNext;
    this.fsReqNext += count;
    return id;
  }
  fsReply(frameBytes) {
    const r = foldResult(frameBytes);
    return { ok: r.status === 0, status: r.status, statusName: r.statusName, meta: r.meta, payloadB64: r.payload ? b64(r.payload) : null };
  }
  async route(path, b) {
    await this.init();
    const a = this.agent;
    const ack = /* @__PURE__ */ __name((r) => ({ ok: r.status === 0, ack: r }), "ack");
    const needActive = /* @__PURE__ */ __name(() => {
      if (!this.active()) {
        const e = new Error("no active session (host stopped, network lost, or never approved)");
        e.code = "NO_SESSION";
        throw e;
      }
    }, "needActive");
    switch (path) {
      case "/connect":
        await this.connect(b.roomId);
        return { ok: true };
      case "/pair": {
        const r = await a.pair({ roomId: this.roomId, pairSecretB64: b.pairSecret });
        const pin = a.pinnedHosts.get(this.roomId);
        this.pins[this.roomId] = { hostPeerId: pin.hostPeerId, spki: b64(pin.hostPubSpkiBytes) };
        await this.ctx.storage.put("pins", this.pins);
        this.ev("PAIRED", { sas: r.sas6Digits });
        return { ok: true, sas6Digits: r.sas6Digits, hostPeerId: pin.hostPeerId };
      }
      case "/session": {
        this.ev("SESSION_REQUESTED");
        await a.requestSession({ roomId: this.roomId });
        this.ev("SESSION_APPROVED_AND_ACTIVE", { sessionId: a.sessionId });
        this.firstFrame = false;
        this.sessionSince = Date.now();
        this.startHb();
        return { ok: true, sessionId: a.sessionId, state: a.state };
      }
      case "/click":
        needActive();
        return ack(await a.click(b.x, b.y, { button: b.button || "left", count: b.count || 1, mods: [] }));
      case "/move": {
        needActive();
        const [x, y] = this.pt(b.x, b.y);
        return ack(await a.move(x, y));
      }
      case "/wheel": {
        needActive();
        const [x, y] = this.pt(b.x, b.y);
        const dy = this.wh(b.dy ?? 0), dx = this.wh(b.dx ?? 0);
        if (!dy && !dx) throw this.bad("wheel needs dx or dy");
        return ack(await a.wheel(x, y, dy, dx));
      }
      case "/drag": {
        needActive();
        const [x1, y1] = this.pt(b.x1, b.y1), [x2, y2] = this.pt(b.x2, b.y2);
        const btn = b.button || "left";
        if (btn !== "left" && btn !== "right") throw this.bad("drag button");
        const d = b.durationMs ?? 250;
        if (!Number.isInteger(d) || d < 50 || d > 1500) throw this.bad("durationMs 50..1500");
        return ack(await a.drag(x1, y1, x2, y2, d, btn));
      }
      // input_batch: bounded timed step sequence executed on the host with real waits
      // (timed gestures, e.g. press-hold-drag on web knobs). Steps use wire op names:
      // mouse_move/mouse_click/mouse_drag/mouse_wheel/key_chord/text_type/request_keyframe,
      // {"op":"wait","ms":0..500}, {"op":"mouse_button","button":"left|right","down":bool,"x"?,"y"?}.
      case "/batch": {
        needActive();
        return ack(await a.batch(this.mapBatchSteps(b.steps)));
      }
      // The wire protocol forbids open-ended held buttons (mouse_down/mouse_up); drag is atomic and the host releases it. Refuse rather than fake it.
      case "/down":
      case "/up": {
        const e = new Error("held mouse buttons are forbidden by the protocol; use /drag (atomic)");
        e.code = "HELD_FORBIDDEN";
        throw e;
      }
      case "/key":
        needActive();
        return ack(await a.keyChord(b.mods || [], b.key));
      case "/type":
        needActive();
        return ack(await a.typeText(b.text));
      case "/shot": {
        needActive();
        return { ok: true, at: (/* @__PURE__ */ new Date()).toISOString(), meta: this.meta && { w: this.meta.captureW, h: this.meta.captureH }, tiles: [...this.tiles.values()].map((t) => ({ x: t.x, y: t.y, w: t.w, h: t.h, d: b64(t.data) })) };
      }
      case "/state":
        return { ok: true, state: a.state, pendingSas: a.state === "AWAITING_HOST_PAIR_APPROVAL" ? a.lastSas6Digits : null, bootAt: this.bootAt, roomId: this.roomId || null, heartbeat: !!this.hb, health: { rxErrors: this.rxErrors || 0, lastRxErrorAgoMs: this.lastRxErrorAt ? Date.now() - this.lastRxErrorAt : null, degraded: !!(this.lastRxErrorAt && Date.now() - this.lastRxErrorAt < 30000), wsOpen: !!(this.ws && this.ws.readyState === 1), tilesHeld: this.tiles ? this.tiles.size : 0, version: "v3" }, sessionSinceMs: this.sessionSince ? Date.now() - this.sessionSince : null, screen: a.getScreenState(), events: this.events.slice(-b.last || -40) };
      case "/end": {
        try {
          await a.endSession();
        } catch {
        }
        this.teardown("USER_END");
        try {
          this.ws && this.ws.close();
        } catch {
        }
        this.ws = null;
        return { ok: true };
      }
      case "/fs/list":
        needActive();
        return this.fsReply(await a.sendFsRequest(buildListFrame(this.nextFsReq(), typeof b.path === "string" ? b.path : "")));
      case "/fs/stat":
        needActive();
        if (typeof b.path !== "string" || !b.path) throw fsBad("path required");
        return this.fsReply(await a.sendFsRequest(buildStatFrame(this.nextFsReq(), b.path)));
      case "/fs/read": {
        needActive();
        if (typeof b.path !== "string" || !b.path) throw fsBad("path required");
        const off = Number(b.offset || 0), len = Number(b.length === undefined ? 262144 : b.length);
        if (!Number.isInteger(off) || off < 0 || !Number.isInteger(len) || len < 1 || len > 262144) throw fsBad("offset/length out of range");
        return this.fsReply(await a.sendFsRequest(buildReadFrame(this.nextFsReq(), b.path, off, len)));
      }
      case "/fs/put-begin": {
        needActive();
        if (this.fsJob) throw fsBad("a put job is already buffered; commit or abort it first");
        this.fsJob = new FsJobBuilder({ path: b.path, mode: b.mode, size: Number(b.size), sha256: b.sha256, baseSha256: b.baseSha256 });
        return { ok: true, uploadId: this.fsJob.uploadId, partMax: KEEPER_PART_MAX };
      }
      case "/fs/put-part": {
        needActive();
        if (!this.fsJob) throw fsBad("no put job; call /fs/put-begin first");
        if (typeof b.bytes !== "string") throw fsBad("bytes (base64) required");
        return { ok: true, ...this.fsJob.addPart(Number(b.offset), unb64(b.bytes)) };
      }
      case "/fs/put-commit": {
        needActive();
        if (!this.fsJob) throw fsBad("no put job; call /fs/put-begin first");
        const job = this.fsJob;
        const total = Math.max(1, Math.ceil(job.size / CHUNK_PAYLOAD_MAX));
        const frames = job.buildFrames(this.nextFsReq(total));
        let last = null;
        for (const f of frames) {
          last = foldResult(await a.sendFsRequest(f.bytes, 6e4));
          if (last.status !== 0) break;
        }
        this.fsJob = null;
        return { ok: last.status === 0, status: last.status, statusName: last.statusName, meta: last.meta };
      }
      case "/fs/put-abort":
        this.fsJob = null;
        return { ok: true };
      default:
        return { ok: false, error: "unknown" };
    }
  }
};
export {
  Keeper,
  index_default as default
};
//# sourceMappingURL=index.js.map
