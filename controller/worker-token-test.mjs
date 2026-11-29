// Local check of the relay credential (run against `wrangler dev --local --var RELAY_TOKEN:<t>`).
// usage: RELAY_BASE=ws://127.0.0.1:8799 RELAY_TOKEN=<t> node controller/worker-token-test.mjs
import assert from "node:assert/strict";
const base = process.env.RELAY_BASE, tok = process.env.RELAY_TOKEN;
const http = base.replace(/^ws/, "http");
const room = "room_tok_" + Buffer.from(crypto.getRandomValues(new Uint8Array(12))).toString("base64url");
const url = `${base}/ws/room/${room}?role=host&v=1`;
const tryWs = (protocols) => new Promise((res) => {
  const ws = protocols ? new WebSocket(url, protocols) : new WebSocket(url);
  ws.addEventListener("open", () => { const p = ws.protocol; ws.close(); res({ opened: true, protocol: p }); });
  ws.addEventListener("error", () => res({ opened: false }));
});
assert.equal((await fetch(`${http}/health`)).status, 200);
assert.equal((await tryWs(null)).opened, false, "no subprotocol refused");
assert.equal((await tryWs(["alkobri.v1"])).opened, false, "no token refused");
assert.equal((await tryWs(["alkobri.v1", "tok.wrongwrongwrongwrongwrong"])).opened, false, "wrong token refused");
assert.equal((await tryWs(["tok." + tok])).opened, false, "token without alkobri.v1 refused");
const ok = await tryWs(["alkobri.v1", "tok." + tok]);
assert.equal(ok.opened, true, "correct credential opens");
assert.equal(ok.protocol, "alkobri.v1", "server selects only the non-secret subprotocol");
assert.ok(!String(ok.protocol).includes(tok), "token is never echoed");
console.log("WORKER TOKEN TEST PASS");
