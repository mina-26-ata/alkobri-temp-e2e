// Signed command client for the keeper. Usage from code:
//   import { keeperCall } from "./keeper-client.mjs";
//   await keeperCall({ url, secret, path: "/connect", body: { roomId } })
// CLI:  KEEPER_URL=https://alkobri-keeper.<sub>.workers.dev KEEPER_CMD_SECRET_FILE=... node keeper-client.mjs /state '{}'
import { createHmac, createHash } from "node:crypto";
import { readFileSync } from "node:fs";

export function signCommand(secret, seq, ts, pathname, bodyText) {
  const bodyHash = createHash("sha256").update(bodyText, "utf8").digest("hex");
  return createHmac("sha256", secret).update(`${seq}.${ts}.${pathname}.${bodyHash}`, "utf8").digest("hex");
}
let lastSeq = 0;
export async function keeperCall({ url, secret, path: p, body = {}, seq }) {
  const bodyText = JSON.stringify(body);
  const ts = Date.now();
  // seq must grow on every command (replays are refused). Time-based start survives restarts of this client.
  lastSeq = Math.max(lastSeq + 1, seq ?? 0, ts);
  const sig = signCommand(secret, lastSeq, ts, p, bodyText);
  const r = await fetch(url.replace(/\/+$/, "") + p, { method: "POST", headers: { "x-seq": String(lastSeq), "x-ts": String(ts), "x-sig": sig, "content-type": "application/json" }, body: bodyText });
  return { status: r.status, json: await r.json().catch(() => null) };
}
if (import.meta.url === `file://${process.argv[1]}`) {
  const secret = readFileSync(process.env.KEEPER_CMD_SECRET_FILE, "utf8").trim();
  const res = await keeperCall({ url: process.env.KEEPER_URL, secret, path: process.argv[2], body: JSON.parse(process.argv[3] || "{}") });
  console.log(JSON.stringify(res.json ?? { status: res.status }));
}
