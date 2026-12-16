// Headless assistant-side controller for Al-Kobri (no browser needed).
// Runs on the assistant's side. Keeps its identity key + pinned host on disk, keeps the
// session alive with a 1s heartbeat, composes screen tiles into a PNG, and exposes a small
// JSON API on 127.0.0.1 only. It cannot bypass the host's local consent dialog.
//
//   node controller/alkobri-controller.mjs [--port 8790] [--state ~/.alkobri-controller.json] [--identity-seed-file PATH] [--relay-token-file PATH]
//
// API (all POST JSON unless noted, GET /state, GET /screenshot.png):
//   /connect {relay, roomId}           open relay socket
//   /pair [{pairSecret}]               first-time pairing (waits for the host's local approval); no code needed
//   /session {}                        request session (waits for the host's local approval)
//   /click {x,y,button?,count?}  /move  /drag  /wheel  /key {mods,key}  /type {text}
//   /end {}
import { webcrypto, randomBytes, timingSafeEqual } from "node:crypto";
import { createServer } from "node:http";
import { readFileSync, writeFileSync, existsSync, chmodSync } from "node:fs";
import { createECDH, hkdfSync } from "node:crypto";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import jpeg from "jpeg-js";
import { PNG } from "pngjs";
import { AutomatedAssistantClient } from "../proto/agent-client.mjs";
import { exportPublicKeySpki } from "../proto/crypto-e2ee.mjs";

const subtle = webcrypto.subtle;
const b64 = (u8) => Buffer.from(u8).toString("base64");
const unb64 = (s) => new Uint8Array(Buffer.from(s, "base64"));

// Deterministic P-256 identity from a high-entropy seed (e.g. a vault secret), so a fresh machine
// recovers the SAME controller identity without ever copying a private key file around.
const P256_N = BigInt("0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");
export async function identityFromSeed(seedBytes) {
  if (!seedBytes || seedBytes.length < 16) throw new Error("seed too short (need >=16 bytes of entropy)");
  for (let ctr = 0; ctr < 8; ctr++) {
    const d = Buffer.from(hkdfSync("sha256", seedBytes, Buffer.from("alkobri-controller-identity-v1"), Buffer.from(String(ctr)), 32));
    const dn = BigInt("0x" + d.toString("hex"));
    if (dn === 0n || dn >= P256_N) continue;
    const ecdh = createECDH("prime256v1"); ecdh.setPrivateKey(d);
    const pt = ecdh.getPublicKey(null, "uncompressed");
    const jb = (u) => Buffer.from(u).toString("base64url");
    const x = jb(pt.subarray(1, 33)), y = jb(pt.subarray(33, 65));
    const priv = await subtle.importKey("jwk", { kty: "EC", crv: "P-256", x, y, d: jb(d), ext: true }, { name: "ECDSA", namedCurve: "P-256" }, true, ["sign"]);
    const pub = await subtle.importKey("jwk", { kty: "EC", crv: "P-256", x, y, ext: true }, { name: "ECDSA", namedCurve: "P-256" }, true, ["verify"]);
    return { privateKey: priv, publicKey: pub };
  }
  throw new Error("seed derivation failed");
}

export class HeadlessController {
  constructor({ statePath, seedPath = null, relayTokenPath = null }) {
    this.relayTokenPath = relayTokenPath;
    this.statePath = statePath;
    this.seedPath = seedPath;
    this.agent = null;
    this.ws = null;
    this.roomId = null;
    this.hb = null;
    this.canvas = null; // {w,h,rgba}
    this.lastError = null;
    this.log = [];
  }

  note(msg) {
    this.log.push(`${new Date().toISOString()} ${msg}`);
    if (this.log.length > 200) this.log.shift();
  }

  async _loadOrCreateAgent() {
    let saved = existsSync(this.statePath) ? JSON.parse(readFileSync(this.statePath, "utf8")) : null;
    let kp;
    if (this.seedPath) {
      // Seed mode: private key is never written to disk; state file holds only pinned (public) host data.
      kp = await identityFromSeed(new Uint8Array(readFileSync(this.seedPath)));
      saved = saved || { hosts: {} };
      saved.hosts = saved.hosts || {};
      delete saved.pkcs8;
      this._save(saved);
    } else if (saved) {
      const priv = await subtle.importKey("pkcs8", unb64(saved.pkcs8), { name: "ECDSA", namedCurve: "P-256" }, true, ["sign"]);
      const pub = await subtle.importKey("spki", unb64(saved.spki), { name: "ECDSA", namedCurve: "P-256" }, true, ["verify"]);
      kp = { privateKey: priv, publicKey: pub };
    } else {
      kp = await subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
      saved = { hosts: {} };
      saved.pkcs8 = b64(new Uint8Array(await subtle.exportKey("pkcs8", kp.privateKey)));
      saved.spki = b64(new Uint8Array(await subtle.exportKey("spki", kp.publicKey)));
      this._save(saved);
    }
    this.saved = saved;
    const spki = await exportPublicKeySpki(kp.publicKey);
    const agent = new AutomatedAssistantClient({ identityKeyPair: kp, viewerPubSpkiBytes: spki, label: "Instinct Assistant" });
    for (const [room, h] of Object.entries(saved.hosts || {})) {
      agent.pinnedHosts.set(room, { hostPeerId: h.hostPeerId, hostPubSpkiBytes: unb64(h.spki) });
    }
    agent.onFrameUpdate = (ev) => this._onFrame(ev);
    this.agent = agent;
  }

  _save(obj) {
    writeFileSync(this.statePath, JSON.stringify(obj), { mode: 0o600 });
    try { chmodSync(this.statePath, 0o600); } catch {}
  }

  async connect({ relay, roomId }) {
    if (!this.agent) await this._loadOrCreateAgent();
    this._closeSocket();
    this.roomId = roomId;
    const base = relay.replace(/\/+$/, "");
    const url = `${base}/ws/room/${encodeURIComponent(roomId)}?role=viewer&v=1`;
    // Relay credential travels as a WebSocket subprotocol (never in the URL); read from a file so it is never on argv.
    let protocols;
    if (this.relayTokenPath) {
      const tok = readFileSync(this.relayTokenPath, "utf8").trim();
      if (tok) protocols = ["alkobri.v1", "tok." + tok];
    }
    const ws = protocols ? new WebSocket(url, protocols) : new WebSocket(url);
    ws.binaryType = "arraybuffer";
    await new Promise((res, rej) => {
      ws.addEventListener("open", res, { once: true });
      ws.addEventListener("error", () => rej(new Error("relay connection failed")), { once: true });
    });
    this.ws = ws;
    this.agent.attachSocket({
      sendJson: (o) => ws.readyState === 1 && ws.send(JSON.stringify(o)),
      sendBinary: (b) => ws.readyState === 1 && ws.send(b),
      close: () => { try { ws.close(); } catch {} },
    });
    ws.addEventListener("message", (ev) => {
      const p = typeof ev.data === "string"
        ? this.agent.onSignalingMessage(JSON.parse(ev.data))
        : this.agent.onEncryptedFrame(new Uint8Array(ev.data));
      p.catch((e) => { this.lastError = e.message; this.note("rx error: " + e.message); });
    });
    ws.addEventListener("close", () => {
      this.note("relay socket closed");
      if (this.agent.state === "ACTIVE_SESSION") this.agent._teardownSession("NETWORK_LOST");
      this._stopHeartbeat();
    });
    this.note("connected " + url);
    return { ok: true };
  }

  _closeSocket() {
    this._stopHeartbeat();
    if (this.ws) { try { this.ws.close(); } catch {} this.ws = null; }
  }

  async pair({ pairSecret = "" }) {
    // v4.2.0: pairing needs no code. An optional one-time code is extra confirmation only.
    const r = await this.agent.pair({ roomId: this.roomId, pairSecretB64: pairSecret || "" });
    const pin = this.agent.pinnedHosts.get(this.roomId);
    this.saved.hosts[this.roomId] = { hostPeerId: pin.hostPeerId, spki: b64(pin.hostPubSpkiBytes) };
    this._save(this.saved);
    this.note("paired; sas=" + r.sas6Digits);
    return { ok: true, sas6Digits: r.sas6Digits, hostPeerId: pin.hostPeerId };
  }

  async session() {
    this.canvas = null;
    const r = await this.agent.requestSession({ roomId: this.roomId });
    this._startHeartbeat();
    this.note("session active");
    return { ok: true, sessionId: this.agent.sessionId, state: this.agent.state };
  }

  _startHeartbeat() {
    this._stopHeartbeat();
    this.hb = setInterval(() => {
      if (this.agent.state === "ACTIVE_SESSION") this.agent.sendPing().catch(() => {});
      else this._stopHeartbeat();
    }, 1000);
  }
  _stopHeartbeat() { if (this.hb) { clearInterval(this.hb); this.hb = null; } }

  _onFrame(ev) {
    if (ev.kind === "meta") {
      const { captureW: w, captureH: h } = ev.meta;
      if (!this.canvas || this.canvas.w !== w || this.canvas.h !== h) {
        this.canvas = { w, h, rgba: Buffer.alloc(w * h * 4, 0) };
      }
    } else if (ev.kind === "tiles" && this.canvas) {
      for (const t of ev.chunk.tiles) {
        try {
          const img = jpeg.decode(Buffer.from(t.data), { useTArray: true });
          for (let row = 0; row < img.height && t.y + row < this.canvas.h; row++) {
            const copyW = Math.min(img.width, this.canvas.w - t.x);
            if (copyW <= 0) break;
            Buffer.from(img.data.buffer, img.data.byteOffset + row * img.width * 4, copyW * 4)
              .copy(this.canvas.rgba, ((t.y + row) * this.canvas.w + t.x) * 4);
          }
        } catch (e) { this.note("tile decode failed: " + e.message); }
      }
    }
  }

  screenshotPng() {
    if (!this.canvas) return null;
    const png = new PNG({ width: this.canvas.w, height: this.canvas.h });
    this.canvas.rgba.copy(png.data);
    return PNG.sync.write(png);
  }

  state() {
    const a = this.agent;
    return {
      state: a ? a.state : "NOT_STARTED",
      roomId: this.roomId,
      paired: !!(this.roomId && this.saved && this.saved.hosts[this.roomId]),
      screen: a ? a.getScreenState() : null,
      hasFrame: !!this.canvas,
      lastError: this.lastError,
      log: this.log.slice(-15),
    };
  }

  async end() { await this.agent.endSession(); this._stopHeartbeat(); return { ok: true }; }
}

function readBody(req) {
  return new Promise((res, rej) => {
    let s = "";
    req.on("data", (c) => { s += c; if (s.length > 65536) { rej(new Error("body too large")); req.destroy(); } });
    req.on("end", () => { try { res(s ? JSON.parse(s) : {}); } catch { rej(new Error("invalid JSON")); } });
  });
}

function tokenOk(given, expected) {
  const a = Buffer.from(String(given || ""));
  const b = Buffer.from(expected);
  return a.length === b.length && timingSafeEqual(a, b);
}

// Hostile web pages can send requests to 127.0.0.1. Defenses: bearer token required on every route,
// requests carrying an Origin header (any browser cross-origin call) are refused, the Host header must be
// a loopback name:port (blocks DNS rebinding), POST bodies must be JSON and are size-capped.
export function startApi(ctl, port = 8790, { token = randomBytes(32).toString("hex") } = {}) {
  const srv = createServer(async (req, res) => {
    const send = (code, obj, type = "application/json") => {
      res.writeHead(code, { "content-type": type });
      res.end(type === "application/json" ? JSON.stringify(obj) : obj);
    };
    try {
      const hostHdr = String(req.headers.host || "");
      const boundPort = srv.address().port;
      if (hostHdr !== `127.0.0.1:${boundPort}` && hostHdr !== `localhost:${boundPort}`) return send(403, { error: "bad host" });
      if (req.headers.origin !== undefined) return send(403, { error: "browser requests are not allowed" });
      const m = /^Bearer (.+)$/.exec(String(req.headers.authorization || ""));
      if (!m || !tokenOk(m[1], token)) return send(401, { error: "missing or wrong token" });
      if (req.method === "POST" && !String(req.headers["content-type"] || "").startsWith("application/json")) return send(415, { error: "application/json required" });
      const u = new URL(req.url, "http://127.0.0.1");
      if (req.method === "GET" && u.pathname === "/state") return send(200, ctl.state());
      if (req.method === "GET" && u.pathname === "/screenshot.png") {
        const png = ctl.screenshotPng();
        return png ? send(200, png, "image/png") : send(404, { error: "no frame yet" });
      }
      if (req.method !== "POST") return send(404, { error: "not found" });
      const b = await readBody(req);
      const a = ctl.agent;
      const ack = (r) => ({ ok: r.status === 0, ack: r });
      switch (u.pathname) {
        case "/connect": return send(200, await ctl.connect(b));
        case "/pair": return send(200, await ctl.pair(b));
        case "/session": return send(200, await ctl.session());
        case "/click": return send(200, ack(await a.click(b.x, b.y, { button: b.button || "left", count: b.count || 1, mods: b.mods || [] })));
        case "/move": return send(200, ack(await a.move(b.x, b.y)));
        case "/drag": return send(200, ack(await a.drag(b.fromX, b.fromY, b.toX, b.toY, b.durationMs || 250)));
        case "/wheel": return send(200, ack(await a.wheel(b.x, b.y, b.dy, b.dx || 0)));
        case "/batch": return send(200, ack(await a.batch(b.steps)));
        case "/key": return send(200, ack(await a.keyChord(b.mods || [], b.key)));
        case "/type": return send(200, ack(await a.typeText(b.text)));
        case "/end": return send(200, await ctl.end());
        default: return send(404, { error: "not found" });
      }
    } catch (e) {
      ctl.lastError = e.message;
      send(500, { ok: false, code: e.code || "ERROR", error: e.message });
    }
  });
  srv.apiToken = token;
  return new Promise((r) => srv.listen(port, "127.0.0.1", () => r(srv)));
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  const arg = (n, d) => { const i = process.argv.indexOf(n); return i > 0 ? process.argv[i + 1] : d; };
  const ctl = new HeadlessController({ statePath: arg("--state", path.join(os.homedir(), ".alkobri-controller.json")), seedPath: arg("--identity-seed-file", null), relayTokenPath: arg("--relay-token-file", null) });
  const srv = await startApi(ctl, Number(arg("--port", 8790)));
  const tokenFile = arg("--token-file", path.join(os.homedir(), ".alkobri-controller.token"));
  writeFileSync(tokenFile, srv.apiToken, { mode: 0o600 });
  console.log("Al-Kobri controller API on http://127.0.0.1:" + arg("--port", 8790) + " (bearer token in " + tokenFile + ")");
}
