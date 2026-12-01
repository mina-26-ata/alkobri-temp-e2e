// Headless self-test: real local relay over real WebSockets + JS host model + the controller HTTP API.
// Proves the controller flow (pair -> session -> frames -> click/type -> end) incl. heartbeat and PNG output.
// It does NOT test the C# host, SendInput, or screen capture (Windows only).
import { identityFromSeed } from "./alkobri-controller.mjs";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import jpeg from "jpeg-js";
import { PNG } from "pngjs";
import { createLocalRelayHttpServer } from "../proto/local-relay-server.mjs";
import { HostSessionMachine } from "../proto/host-session-fsm.mjs";
import { generateIdentityKeyPair, exportPublicKeySpki } from "../proto/crypto-e2ee.mjs";
import { HeadlessController, startApi } from "./alkobri-controller.mjs";

const relay = { close() {} };
const relayUrl = (process.env.RELAY_URL || "ws://127.0.0.1:8799").replace(/\/+$/, ""); // e.g. ws://127.0.0.1:8799/t/<RELAY_TOKEN>
const roomId = "room_wd_" + Buffer.from(crypto.getRandomValues(new Uint8Array(12))).toString("base64url"); // fresh room: DO state persists locally

const hostKp = await generateIdentityKeyPair();
const host = new HostSessionMachine({
  roomId, identityKeyPair: hostKp, hostPubSpkiBytes: await exportPublicKeySpki(hostKp.publicKey),
  screenBounds: { originX: 0, originY: 0, captureW: 256, captureH: 128, virtualOriginX: 0, virtualOriginY: 0, virtualWidth: 256, virtualHeight: 128, dpiPercent: 100 },
});
const TOK = process.env.RELAY_TOKEN || ""; // optional relay credential, sent as subprotocol only
const hws = TOK ? new WebSocket(`${relayUrl}/ws/room/${roomId}?role=host&v=1`, ["alkobri.v1", "tok." + TOK]) : new WebSocket(`${relayUrl}/ws/room/${roomId}?role=host&v=1`);
hws.binaryType = "arraybuffer";
await new Promise((r) => hws.addEventListener("open", r, { once: true }));
hws.addEventListener("message", (ev) => {
  (typeof ev.data === "string" ? host.onSignalingMessage(JSON.parse(ev.data)) : host.onEncryptedFrame(new Uint8Array(ev.data))).catch((e) => console.error("host rx", e.message));
});
await host.startListening({ sendJson: (o) => hws.send(JSON.stringify(o)), sendBinary: (b) => hws.send(b), close() {} });
const invite = await host.openPairingInvite();

const statePath = path.join(mkdtempSync(path.join(os.tmpdir(), "ctl-")), "state.json");
const tokFile = path.join(path.dirname(statePath), "relay.token"); if (TOK) writeFileSync(tokFile, TOK, { mode: 0o600 });
const ctl = new HeadlessController({ statePath, relayTokenPath: TOK ? tokFile : null });
const api = await startApi(ctl, 0);
const base = `http://127.0.0.1:${api.address().port}`;
const H = { authorization: "Bearer " + api.apiToken, "content-type": "application/json" };
const post = async (p, b = {}) => (await fetch(base + p, { method: "POST", headers: H, body: JSON.stringify(b) })).json();
const waitFor = async (fn, ms = 5000) => { const t = Date.now(); while (!(await fn())) { if (Date.now() - t > ms) throw new Error("waitFor timeout"); await new Promise((r) => setTimeout(r, 25)); } };

// --- API hardening checks ---
assert.equal((await fetch(base + "/state")).status, 401, "no token must be refused");
assert.equal((await fetch(base + "/state", { headers: { authorization: "Bearer wrong" } })).status, 401);
assert.equal((await fetch(base + "/state", { headers: { ...H, origin: "https://evil.example" } })).status, 403, "browser Origin must be refused");
assert.equal((await fetch(base + "/click", { method: "POST", headers: { authorization: H.authorization, "content-type": "text/plain" }, body: "{}" })).status, 415);
{
  const http = await import("node:http");
  const code = await new Promise((r) => http.request({ host: "127.0.0.1", port: api.address().port, path: "/state", headers: { host: "evil.example", authorization: H.authorization } }, (res) => { res.resume(); r(res.statusCode); }).end());
  assert.equal(code, 403, "rebinding Host must be refused");
}
assert.equal((await fetch(base + "/state", { headers: H })).status, 200);
assert.equal((await post("/connect", { relay: relayUrl, roomId })).ok, true);
const pairP = post("/pair", { pairSecret: invite.pairSecretB64 });
await waitFor(() => host.state === "PENDING_PAIR_APPROVAL");
await host.approvePairing();          // stands in for the human clicking approve on Windows
const pr = await pairP; assert.ok(pr.sas6Digits, JSON.stringify(pr));

const sessP = post("/session");
await waitFor(() => host.state === "PENDING_SESSION_APPROVAL");
await host.approveSession();
const sr = await sessP; assert.equal(sr.state, "ACTIVE_SESSION", JSON.stringify(sr));
await waitFor(() => ctl.agent.getScreenState().captureW === 256);

// host sends a real red JPEG tile
const rgba = Buffer.alloc(64 * 64 * 4); for (let i = 0; i < rgba.length; i += 4) { rgba[i] = 255; rgba[i + 3] = 255; }
const jpg = jpeg.encode({ data: rgba, width: 64, height: 64 }, 90).data;
await host.sendScreenTiles({ frameId: 2, isKeyframe: true, tiles: [{ x: 32, y: 16, w: 64, h: 64, data: new Uint8Array(jpg) }] });
await waitFor(() => ctl.state().screen.tilesReceived >= 1);
const png = PNG.sync.read(Buffer.from(await (await fetch(base + "/screenshot.png", { headers: H })).arrayBuffer()));
assert.equal(png.width, 256);
const px = (x, y) => png.data.slice((y * 256 + x) * 4, (y * 256 + x) * 4 + 3);
assert.ok(px(50, 40)[0] > 200 && px(50, 40)[1] < 60, "tile pixel should be red");
assert.equal(px(5, 5)[0], 0, "outside tile stays black");

const c = await post("/click", { x: 100, y: 50 }); assert.equal(c.ok, true, JSON.stringify(c));
const t = await post("/type", { text: "مرحبا Hello" }); assert.equal(t.ok, true, JSON.stringify(t));
const oob = await post("/click", { x: 999, y: 999 }); assert.equal(oob.ok, false);
const bt = await post("/batch", { steps: [{ op: "mouse_button", button: "left", down: true, x: 100, y: 50 }, { op: "wait", ms: 60 }, { op: "mouse_move", x: 120, y: 60 }, { op: "wait", ms: 60 }, { op: "mouse_button", button: "left", down: false }] }); assert.equal(bt.ok, true, JSON.stringify(bt));
const badBt = await post("/batch", { steps: [{ op: "mouse_button", button: "left", down: true }] }); assert.equal(badBt.ok, false);
await new Promise((r) => setTimeout(r, 2500)); // heartbeat keeps running
assert.equal(ctl.state().state, "ACTIVE_SESSION");
assert.equal((await post("/end")).ok, true);
const st = ctl.state(); assert.equal(st.state, "DISCONNECTED");
assert.ok(JSON.parse(await (await import("node:fs/promises")).readFile(statePath, "utf8")).hosts[roomId], "pinned host persisted");

// reconnect with a NEW controller object from persisted state: must be able to request a session without re-pairing
const ctl2 = new HeadlessController({ statePath, relayTokenPath: TOK ? tokFile : null });
const api2 = await startApi(ctl2, 0);
const post2 = async (p, b = {}) => (await fetch(`http://127.0.0.1:${api2.address().port}${p}`, { method: "POST", headers: { authorization: "Bearer " + api2.apiToken, "content-type": "application/json" }, body: JSON.stringify(b) })).json();
await post2("/connect", { relay: relayUrl, roomId });
const s2P = post2("/session");
await waitFor(() => host.state === "PENDING_SESSION_APPROVAL");
await host.approveSession();
assert.equal((await s2P).state, "ACTIVE_SESSION");
console.log("SELFTEST PASS: API auth/origin/host checks, pair, session, tiles->PNG, click, type, OOB reject, heartbeat, end, persisted re-session");
{
  const seed = new Uint8Array(32).fill(7);
  const a = await identityFromSeed(seed), b = await identityFromSeed(seed), c = await identityFromSeed(new Uint8Array(32).fill(8));
  const sp = async (k) => Buffer.from(await crypto.subtle.exportKey("spki", k.publicKey)).toString("hex");
  if ((await sp(a)) !== (await sp(b))) throw new Error("seed identity not deterministic");
  if ((await sp(a)) === (await sp(c))) throw new Error("different seeds gave same identity");
  const sig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, a.privateKey, new Uint8Array([1,2,3]));
  if (!(await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, b.publicKey, sig, new Uint8Array([1,2,3])))) throw new Error("seed identity sign/verify failed");
  console.log("SEED IDENTITY PASS: deterministic, distinct per seed, sign/verify ok");
}
process.exit(0);
