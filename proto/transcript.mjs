// ALKOBRI-PROTO v1 — Canonical Byte Transcript & Base64URL Utilities
// Zero external dependencies; compatible with Browser ES Modules and Node.js.

const textEncoder = new TextEncoder();
const SIG_DOMAIN_BYTES = textEncoder.encode("ALKOBRI-SIG-v1\0");
const PAIR_HMAC_DOMAIN_BYTES = textEncoder.encode("ALKOBRI-PAIR-TOKEN-v1\0");

export function utf8Bytes(str) {
  if (typeof str !== "string") {
    throw new TypeError("Expected string for UTF-8 encoding");
  }
  return textEncoder.encode(str);
}

export function u8Bytes(val) {
  if (!Number.isInteger(val) || val < 0 || val > 0xff) {
    throw new RangeError(`Invalid uint8 value: ${val}`);
  }
  return new Uint8Array([val]);
}

export function u32BeBytes(val) {
  if (!Number.isInteger(val) || val < 0 || val > 0xffffffff) {
    throw new RangeError(`Invalid uint32 value: ${val}`);
  }
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, val, false);
  return out;
}

export function u64BeBytes(val) {
  const big = typeof val === "bigint" ? val : BigInt(val);
  if (big < 0n || big > 0xffffffffffffffffn) {
    throw new RangeError(`Invalid uint64 value: ${val}`);
  }
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, big, false);
  return out;
}

export function concatBytes(...arrays) {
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

export function base64urlEncode(bytes) {
  if (!(bytes instanceof Uint8Array)) {
    throw new TypeError("Expected Uint8Array");
  }
  let binary = "";
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function base64urlDecode(str) {
  if (typeof str !== "string" || !/^[A-Za-z0-9_-]*$/.test(str)) {
    throw new Error("Invalid base64url string");
  }
  const padLen = (4 - (str.length % 4)) % 4;
  const b64 = str.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat(padLen);
  const binary = atob(b64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

/**
 * Canonical length-prefixed transcript:
 * ASCII("ALKOBRI-SIG-v1\0") || ASCII(msgType) || 0x00 || SUM([uint32_be(len(F_i)) || F_i])
 * Prevents delimiter-collision and JSON key-order ambiguities across implementations.
 */
export function buildSigningTranscript(msgType, fieldByteArrays) {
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

export function buildPairTokenHmacInput(challengeId, hostPubSpki, viewerPubSpki) {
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

export const TranscriptLayouts = {
  hostRegister({ v = 1, roomId, hostPubSpki, pairingOpen, tsMs }) {
    return buildSigningTranscript("host_register", [
      u8Bytes(v),
      utf8Bytes(roomId),
      hostPubSpki,
      u8Bytes(pairingOpen ? 1 : 0),
      u64BeBytes(tsMs),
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
      u64BeBytes(expiresAtMs),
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
    pairTokenHmac,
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
      pairTokenHmac,
    ]);
  },

  pairConfirm({ v = 1, roomId, challengeId, hostPubSpki, viewerPubSpki, sas6Digits }) {
    return buildSigningTranscript("pair_confirm", [
      u8Bytes(v),
      utf8Bytes(roomId),
      utf8Bytes(challengeId),
      hostPubSpki,
      viewerPubSpki,
      utf8Bytes(sas6Digits),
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
    viewerEphemEcdhSpki,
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
      viewerEphemEcdhSpki,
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
    dtlsFpSha256 = "",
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
      utf8Bytes(dtlsFpSha256),
    ]);
  },

  webrtcSignal({ v = 1, sessionId, signalSeq, kind, payloadJson }) {
    return buildSigningTranscript("webrtc_signal", [
      u8Bytes(v),
      utf8Bytes(sessionId),
      u32BeBytes(signalSeq),
      utf8Bytes(kind),
      utf8Bytes(payloadJson),
    ]);
  },

  sessionEnd({ v = 1, sessionId, reasonCode, tsMs }) {
    return buildSigningTranscript("session_end", [
      u8Bytes(v),
      utf8Bytes(sessionId),
      utf8Bytes(reasonCode),
      u64BeBytes(tsMs),
    ]);
  },

  sasV1({ roomId, nonceH, nonceV, hostPubSpki, viewerPubSpki }) {
    return buildSigningTranscript("sas_v1", [
      utf8Bytes(roomId),
      nonceH,
      nonceV,
      hostPubSpki,
      viewerPubSpki,
    ]);
  },
};
