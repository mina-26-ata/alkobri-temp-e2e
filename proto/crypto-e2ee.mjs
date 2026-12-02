// ALKOBRI-E2EE v1 — WebCrypto Reference Implementation
// Uses standard ECDSA P-256 (IEEE P1363), ECDH P-256, HKDF-SHA256, and AES-256-GCM
// with Session-Scoped Monotonic Sequence Numbers and Epoch Fencing across transport switches.

import {
  TranscriptLayouts,
  buildPairTokenHmacInput,
  concatBytes,
  utf8Bytes,
} from "./transcript.mjs";

const subtle = globalThis.crypto?.subtle;
if (!subtle) {
  throw new Error("WebCrypto (globalThis.crypto.subtle) is required");
}

export const PROTO_VERSION = 0x01;
export const DIR_H2V = 0x01;
export const DIR_V2H = 0x02;
export const AAD_BYTE_LENGTH = 14;
export const GCM_TAG_BYTE_LENGTH = 16;
export const MAX_WIRE_PACKET_BYTES = 524288; // 512 KiB
export const MAX_SAFE_SEQ = (1n << 48n) - 1n;

export class ProtocolError extends Error {
  constructor(code, message) {
    super(message || code);
    this.name = "ProtocolError";
    this.code = code;
  }
}

export function randomBytes(len) {
  const out = new Uint8Array(len);
  const maxChunk = 65536;
  for (let offset = 0; offset < len; offset += maxChunk) {
    const end = Math.min(len, offset + maxChunk);
    globalThis.crypto.getRandomValues(out.subarray(offset, end));
  }
  return out;
}

export function timingSafeEqualBytes(a, b) {
  if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array)) return false;
  if (a.byteLength !== b.byteLength) return false;
  let diff = 0;
  for (let i = 0; i < a.byteLength; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

export async function generateIdentityKeyPair({ extractable = false } = {}) {
  return subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    extractable,
    ["sign", "verify"]
  );
}

export async function generateEphemeralEcdhKeyPair() {
  return subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" },
    false,
    ["deriveBits"]
  );
}

export async function exportPublicKeySpki(publicKey) {
  const buf = await subtle.exportKey("spki", publicKey);
  return new Uint8Array(buf);
}

export async function importEcdsaPublicKeySpki(spkiBytes) {
  return subtle.importKey(
    "spki",
    spkiBytes,
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["verify"]
  );
}

export async function importEcdhPublicKeySpki(spkiBytes) {
  return subtle.importKey(
    "spki",
    spkiBytes,
    { name: "ECDH", namedCurve: "P-256" },
    true,
    []
  );
}

export async function computePeerId(spkiBytes) {
  const digest = new Uint8Array(await subtle.digest("SHA-256", spkiBytes));
  return Array.from(digest.subarray(0, 16), (b) => b.toString(16).padStart(2, "0")).join("");
}

export async function signTranscript(privateKey, transcriptBytes) {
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

export async function verifyTranscript(publicKey, transcriptBytes, signatureBytes) {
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

export async function computePairTokenHmac(pairSecretBytes, challengeId, hostPubSpki, viewerPubSpki) {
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

export async function computeSas6Digits({ roomId, nonceH, nonceV, hostPubSpki, viewerPubSpki }) {
  const transcript = TranscriptLayouts.sasV1({
    roomId,
    nonceH,
    nonceV,
    hostPubSpki,
    viewerPubSpki,
  });
  const digest = new Uint8Array(await subtle.digest("SHA-256", transcript));
  const num = new DataView(digest.buffer).getUint32(0, false) % 1_000_000;
  return String(num).padStart(6, "0");
}

async function deriveDirectionalMaterial(hkdfBaseKey, salt, infoStr) {
  const bits = await subtle.deriveBits(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt,
      info: utf8Bytes(infoStr),
    },
    hkdfBaseKey,
    36 * 8 // 32-byte AES-256 key + 4-byte IV prefix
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

export async function deriveSessionKeys({
  myEphemPrivateKey,
  peerEphemPublicSpki,
  nonceH,
  nonceV,
  sessionId,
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

function buildPacketAad(dir, epoch, seqBig) {
  const aad = new Uint8Array(AAD_BYTE_LENGTH);
  const dv = new DataView(aad.buffer);
  dv.setUint8(0, PROTO_VERSION);
  dv.setUint8(1, dir);
  dv.setUint32(2, epoch, false);
  dv.setBigUint64(6, seqBig, false);
  return aad;
}

function buildGcmIv(ivPrefix4, seqBig) {
  const iv = new Uint8Array(12);
  iv.set(ivPrefix4, 0);
  new DataView(iv.buffer).setBigUint64(4, seqBig, false);
  return iv;
}

/**
 * Bidirectional E2EE Session Channel with:
 * 1. Session-global monotonic `txSeq` (NEVER reset across WSS <-> WebRTC switches, preventing AES-GCM nonce reuse).
 * 2. Monotonic `epoch` fence in AAD so delayed stragglers from a retired transport leg are rejected (`E_STALE_EPOCH`).
 * 3. State mutation (`rxCurrentEpoch`, `rxMaxSeq`) occurs ONLY AFTER AES-256-GCM tag verification succeeds.
 */
export class SessionCipherEndpoint {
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
    this.rxWindow = 0n; // bit i set => packet (rxMaxSeq - i) already accepted (sliding 64-packet window)
    this.lateAccepted = 0;
    this.replaysDropped = 0;
    this.destroyed = false;
  }

  advanceTxEpoch() {
    this._ensureAlive();
    if (this.txEpoch >= 0xffffffff) {
      throw new ProtocolError("E_HOST_STOPPED", "Transport epoch exhausted");
    }
    this.txEpoch += 1;
    // CRITICAL: this.txSeq is intentionally NOT reset to 0n.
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
      // Sliding replay window: a packet that arrives late is accepted once; duplicates and very old ones are dropped.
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

    // State advances ONLY after cryptographic authentication succeeds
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
      seqGap,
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
}
