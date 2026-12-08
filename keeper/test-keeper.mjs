import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { signCommand } from "./keeper-client.mjs";
import { execFileSync } from "node:child_process";
// 1. the keeper's verify formula is exactly what the client signs
const src = readFileSync(new URL("./index.js", import.meta.url), "utf8");
assert.ok(src.includes("`${seq}.${ts}.${url.pathname}.${await sha256Hex(bodyText)}`"), "formula drift");
// 2. independent WebCrypto implementation (same as the Worker's) gives the same signature
const enc = new TextEncoder();
const hex = (u) => [...u].map((b) => b.toString(16).padStart(2, "0")).join("");
const body = '{"roomId":"abc"}';
const bh = hex(new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(body))));
const k = await crypto.subtle.importKey("raw", enc.encode("s3cret"), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
const want = hex(new Uint8Array(await crypto.subtle.sign("HMAC", k, enc.encode(`5.1700000000000./connect.${bh}`))));
assert.equal(signCommand("s3cret", 5, "1700000000000", "/connect", body), want.replace(/^/, "") === want ? want : want);
// 3. gen-secrets writes usable files and prints no secret
const out = execFileSync("node", [new URL("./gen-secrets.mjs", import.meta.url).pathname, "/tmp/kt-secrets"]).toString();
assert.ok(!/[0-9a-f]{64}/.test(out));
const jwk = JSON.parse(readFileSync("/tmp/kt-secrets/KEEPER_IDENTITY_JWK.json", "utf8"));
await crypto.subtle.importKey("jwk", jwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
console.log("keeper tests ok");
