// Trusted Local Loopback Static Server for Al-Kobri Browser Viewer (`127.0.0.1` ONLY)
// Serves `d:\alkobri\viewer` and `d:\alkobri\proto` locally so the Automated Assistant's
// browser operates in a W3C Secure Context (`http://127.0.0.1:<port>`) without trusting cloud JS.

import { readFile } from "node:fs/promises";
import { createServer } from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = path.resolve(__dirname, "..");
const ALLOWED_PREFIXES = [
  path.join(PROJECT_ROOT, "viewer") + path.sep,
  path.join(PROJECT_ROOT, "proto") + path.sep,
  path.join(PROJECT_ROOT, "shared") + path.sep,
];

const MIME_TYPES = {
  ".html": "text/html; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".css": "text/css; charset=utf-8",
};

const CSP_HEADER =
  "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src ws: wss:; img-src 'self' blob: data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'";

export function createTrustedViewerServer() {
  return createServer(async (req, res) => {
    try {
      const reqUrl = new URL(req.url || "/", "http://127.0.0.1");
      let relPath = decodeURIComponent(reqUrl.pathname);
      if (relPath === "/" || relPath === "/viewer" || relPath === "/viewer/") {
        relPath = "/viewer/index.html";
      }

      const resolved = path.resolve(PROJECT_ROOT, "." + relPath);
      const isAllowed = ALLOWED_PREFIXES.some((prefix) => resolved.startsWith(prefix));
      if (!isAllowed) {
        res.writeHead(403, { "Content-Type": "text/plain; charset=utf-8" });
        res.end("Forbidden path");
        return;
      }

      const content = await readFile(resolved);
      const ext = path.extname(resolved).toLowerCase();
      res.writeHead(200, {
        "Content-Type": MIME_TYPES[ext] || "application/octet-stream",
        "Content-Security-Policy": CSP_HEADER,
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "no-store",
      });
      res.end(content);
    } catch {
      res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
      res.end("Not found");
    }
  });
}

// Only listen if invoked directly via CLI (never auto-listens when imported in tests)
if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url))) {
  const port = Number(process.env.ALKOBRI_VIEWER_PORT || 8788);
  const server = createTrustedViewerServer();
  server.listen(port, "127.0.0.1", () => {
    const addr = server.address();
    console.log(`Al-Kobri Trusted Viewer listening on http://127.0.0.1:${addr.port}/viewer/index.html`);
  });
}
