// Local CORS-enabled HTTP server for EUComplianceMesh (Portal + Site 1 + Site 2 in docs/).
// Serves public Open Agentic Web artifacts with Access-Control-Allow-Origin: *
// matching GitHub Pages (main /docs -> https://ngrey9.github.io/eu-compliance-agentic-web/).
//
// Usage:
//   node server/serve-mesh.mjs
//     -> Portal (docs/)              : http://127.0.0.1:8090/
//     -> Site 1 (docs/invoice-node/) : http://127.0.0.1:8091/
//     -> Site 2 (docs/cra-peer/)     : http://localhost:8092/
//   node server/serve-mesh.mjs --root docs --base-path /eu-compliance-agentic-web --host 127.0.0.1 --port 8090
//   node server/serve-mesh.mjs --root docs/invoice-node --host 127.0.0.1 --port 8091

import { readFile, stat } from "node:fs/promises";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = path.resolve(HERE, "..");
const DOCS_ROOT = path.join(PROJECT_ROOT, "docs");

const MIME_TYPES = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".mjs": "application/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".hocon": "text/plain; charset=utf-8",
  ".svg": "image/svg+xml",
  ".txt": "text/plain; charset=utf-8",
  ".xml": "application/xml; charset=utf-8",
};

function normalizeBasePath(basePath = "") {
  const trimmed = String(basePath || "").trim().replace(/^\/+|\/+$/g, "");
  return trimmed ? `/${trimmed}` : "";
}

export function createStaticServer(rootDir, options = {}) {
  const resolvedRoot = path.resolve(rootDir);
  const cleanBase = normalizeBasePath(options.basePath);

  return http.createServer(async (req, res) => {
    try {
      const urlObj = new URL(req.url || "/", "http://127.0.0.1");
      const rawPath = decodeURIComponent(urlObj.pathname);

      let relPath = rawPath;
      if (cleanBase) {
        if (rawPath === cleanBase) {
          res.writeHead(301, {
            Location: `${cleanBase}/${urlObj.search}`,
            "Access-Control-Allow-Origin": "*",
          });
          res.end();
          return;
        }
        if (!rawPath.startsWith(`${cleanBase}/`)) {
          res.writeHead(404, {
            "Content-Type": "text/plain; charset=utf-8",
            "Access-Control-Allow-Origin": "*",
          });
          res.end("Not Found");
          return;
        }
        relPath = rawPath.slice(cleanBase.length);
      }

      const trailingSlash = relPath.endsWith("/");
      const candidateRel = trailingSlash ? `${relPath}index.html` : relPath;
      const safeRel = path.normalize(candidateRel).replace(/^(\.\.(\/|\\|$))+/, "").replace(/^[/\\]+/, "");
      let filePath = path.resolve(resolvedRoot, safeRel);

      if (filePath !== resolvedRoot && !filePath.startsWith(resolvedRoot + path.sep)) {
        res.writeHead(403, { "Content-Type": "text/plain; charset=utf-8" });
        res.end("Forbidden");
        return;
      }

      let info = null;
      try {
        info = await stat(filePath);
        if (info.isDirectory()) {
          if (!trailingSlash) {
            res.writeHead(301, {
              Location: `${rawPath}/${urlObj.search}`,
              "Access-Control-Allow-Origin": "*",
            });
            res.end();
            return;
          }
          filePath = path.join(filePath, "index.html");
          info = await stat(filePath);
        }
      } catch {
        info = null;
      }

      if (!info || !info.isFile()) {
        res.writeHead(404, {
          "Content-Type": "text/plain; charset=utf-8",
          "Access-Control-Allow-Origin": "*",
        });
        res.end("Not Found");
        return;
      }

      const ext = path.extname(filePath).toLowerCase();
      const contentType = MIME_TYPES[ext] || "application/octet-stream";
      const headers = {
        "Content-Type": contentType,
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Methods": "GET, HEAD, OPTIONS",
        "Access-Control-Allow-Headers": "Content-Type, Accept",
        "Cache-Control": "no-store",
      };

      if (req.method === "OPTIONS") {
        res.writeHead(204, headers);
        res.end();
        return;
      }

      const body = await readFile(filePath);
      res.writeHead(200, headers);
      if (req.method === "HEAD") {
        res.end();
        return;
      }
      res.end(body);
    } catch (err) {
      res.writeHead(500, { "Content-Type": "text/plain; charset=utf-8" });
      res.end(err instanceof Error ? err.message : "Internal Server Error");
    }
  });
}

export async function startServer(rootDir, host = "127.0.0.1", port = 0, options = {}) {
  const cleanBase = normalizeBasePath(options.basePath);
  const server = createStaticServer(rootDir, { basePath: cleanBase });
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, host, () => resolve());
  });
  const addr = server.address();
  return {
    server,
    host,
    port: addr.port,
    basePath: cleanBase,
    url: `http://${host}:${addr.port}${cleanBase}/`,
    close: () => new Promise((resolve) => server.close(() => resolve())),
  };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const args = process.argv.slice(2);
  const flag = (name, fallback) => {
    const idx = args.indexOf(name);
    return idx >= 0 && args[idx + 1] ? args[idx + 1] : fallback;
  };
  const singleRoot = flag("--root", null);
  const basePath = flag("--base-path", "");
  if (singleRoot) {
    const host = flag("--host", "127.0.0.1");
    const port = Number(flag("--port", "8091"));
    const started = await startServer(path.resolve(PROJECT_ROOT, singleRoot), host, port, { basePath });
    console.log(`Serving ${singleRoot} at ${started.url} (CORS: *)`);
  } else {
    const portal = await startServer(DOCS_ROOT, "127.0.0.1", 8090, { basePath });
    const invoice = await startServer(path.join(DOCS_ROOT, "invoice-node"), "127.0.0.1", 8091);
    const cra = await startServer(path.join(DOCS_ROOT, "cra-peer"), "localhost", 8092);
    console.log(`EUComplianceMesh Portal : ${portal.url}`);
    console.log(`Site 1 (EUFlow Invoice) : ${invoice.url}`);
    console.log(`Site 2 (CRAGuard Peer)  : ${cra.url}`);
  }
}
