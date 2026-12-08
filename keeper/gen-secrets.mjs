// Generates the keeper's two secrets into files (nothing is printed). Run by the assistant on its own machine.
//   node keeper/gen-secrets.mjs <outDir>
// Writes <outDir>/KEEPER_IDENTITY_JWK.json and <outDir>/KEEPER_CMD_SECRET.txt (mode 600).
// Upload them with:  npx wrangler secret put KEEPER_IDENTITY_JWK < file   (same for KEEPER_CMD_SECRET)
// then keep them only in the assistant's own secret store.
import { generateKeyPairSync, randomBytes } from "node:crypto";
import { writeFileSync, mkdirSync } from "node:fs";
import path from "node:path";
const out = process.argv[2];
if (!out) { console.error("usage: node gen-secrets.mjs <outDir>"); process.exit(2); }
mkdirSync(out, { recursive: true });
const { privateKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
const jwk = privateKey.export({ format: "jwk" });
writeFileSync(path.join(out, "KEEPER_IDENTITY_JWK.json"), JSON.stringify({ kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y, d: jwk.d }), { mode: 0o600 });
writeFileSync(path.join(out, "KEEPER_CMD_SECRET.txt"), randomBytes(32).toString("hex"), { mode: 0o600 });
console.log("secrets written to " + out + " (values not printed)");
