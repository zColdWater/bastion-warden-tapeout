#!/usr/bin/env node
// HTTP API + static host for the web UI.
//   GET  /api/health
//   GET  /api/tools                 -> tool list (same as MCP tools/list)
//   POST /api/tools/:name  {args}   -> tool result
//   GET  /                          -> web/index.html ; /core/* -> server/src/* (isomorphic modules used by the UI)

import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { extname, join, normalize, dirname, sep } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { buildTools, META } from './tools.js';

const HERE = dirname(fileURLToPath(import.meta.url));
const WEB = normalize(join(HERE, '..', '..', 'web'));
const CORE = HERE;
const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.json': 'application/json', '.svg': 'image/svg+xml' };
const json = (v) => JSON.stringify(v, (_, x) => (typeof x === 'bigint' ? x.toString() : x));

export function createApp(tools = buildTools()) {
  return async function app(req, res) {
    const url = new URL(req.url, 'http://localhost');
    const send = (code, body, type = 'application/json') => {
      res.writeHead(code, { 'content-type': type, 'access-control-allow-origin': '*', 'x-content-type-options': 'nosniff' });
      res.end(typeof body === 'string' || body instanceof Uint8Array ? body : json(body));
    };
    try {
      if (req.method === 'OPTIONS') {
        res.writeHead(204, { 'access-control-allow-origin': '*', 'access-control-allow-methods': 'GET,POST', 'access-control-allow-headers': 'content-type' });
        return res.end();
      }
      if (url.pathname === '/api/health') return send(200, { ok: true, ...META });
      if (url.pathname === '/api/tools' && req.method === 'GET') {
        return send(200, Object.entries(tools).map(([name, t]) => ({ name, description: t.description, inputSchema: t.inputSchema })));
      }
      const m = url.pathname.match(/^\/api\/tools\/([a-z_]+)$/);
      if (m && req.method === 'POST') {
        const t = tools[m[1]];
        if (!t) return send(404, { error: 'unknown tool' });
        let raw = '';
        for await (const chunk of req) { raw += chunk; if (raw.length > 1_000_000) return send(413, { error: 'body too large' }); }
        let args = {};
        try { args = raw ? JSON.parse(raw) : {}; } catch { return send(400, { error: 'invalid JSON' }); }
        try { return send(200, await t.handler(args)); } catch (e) { return send(400, { error: e.message }); }
      }
      if (req.method !== 'GET') return send(405, { error: 'method not allowed' });
      // Static files: /core/* from server/src, everything else from web/.
      let root = WEB;
      let rel = url.pathname === '/' ? '/index.html' : url.pathname;
      if (rel.startsWith('/core/')) { root = CORE; rel = rel.slice('/core'.length); }
      const file = normalize(join(root, decodeURIComponent(rel)));
      if (!file.startsWith(root + sep)) return send(403, { error: 'forbidden' });
      const body = await readFile(file).catch(() => null);
      if (!body) return send(404, { error: 'not found' });
      return send(200, body, TYPES[extname(file)] || 'application/octet-stream');
    } catch (e) {
      return send(500, { error: e.message });
    }
  };
}

if (import.meta.url === pathToFileURL(process.argv[1] || '').href) {
  const port = Number(process.env.PORT || 8787);
  createServer(createApp()).listen(port, process.env.HOST || undefined, () => console.log(`Bastion Warden on http://localhost:${port}  (X Layer chainId 196, read-only)`));
}
