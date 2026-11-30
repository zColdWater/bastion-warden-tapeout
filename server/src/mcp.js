#!/usr/bin/env node
// MCP server (JSON-RPC 2.0 over stdio, newline-delimited) exposing the Bastion Warden tools to AI agents.
// Usage in an MCP client config: { "command": "node", "args": ["<repo>/server/src/mcp.js"] }

import { buildTools, META } from './tools.js';
import { pathToFileURL } from 'node:url';

export const PROTOCOL_VERSION = '2025-06-18';

const json = (v) => JSON.stringify(v, (_, x) => (typeof x === 'bigint' ? x.toString() : x));

/** Pure request handler, exported for tests. Returns a response object or null for notifications. */
export function createMcpHandler(tools = buildTools()) {
  return async function handle(msg) {
    const { id, method, params } = msg || {};
    const isNotification = id === undefined || id === null;
    const reply = (result) => (isNotification ? null : { jsonrpc: '2.0', id, result });
    const fail = (code, message) => (isNotification ? null : { jsonrpc: '2.0', id, error: { code, message } });
    try {
      switch (method) {
        case 'initialize':
          return reply({
            protocolVersion: params?.protocolVersion || PROTOCOL_VERSION,
            capabilities: { tools: { listChanged: false } },
            serverInfo: { name: META.name, version: META.version },
            instructions: 'Read-only ShipBastion audit and guardrail tools for TapeOut circuits on X Layer (chainId 196). No tool can send transactions.',
          });
        case 'notifications/initialized':
        case 'initialized':
          return null;
        case 'ping':
          return reply({});
        case 'tools/list':
          return reply({ tools: Object.entries(tools).map(([name, t]) => ({ name, description: t.description, inputSchema: t.inputSchema })) });
        case 'tools/call': {
          const t = tools[params?.name];
          if (!t) return fail(-32602, `unknown tool: ${params?.name}`);
          try {
            const out = await t.handler(params.arguments || {});
            return reply({ content: [{ type: 'text', text: json(out) }], structuredContent: JSON.parse(json(out)), isError: false });
          } catch (e) {
            return reply({ content: [{ type: 'text', text: `error: ${e.message}` }], isError: true });
          }
        }
        default:
          return fail(-32601, `method not found: ${method}`);
      }
    } catch (e) {
      return fail(-32603, e.message);
    }
  };
}

export function serveStdio(handle = createMcpHandler(), input = process.stdin, output = process.stdout) {
  let buf = '';
  input.setEncoding('utf8');
  input.on('data', async (chunk) => {
    buf += chunk;
    let nl;
    while ((nl = buf.indexOf('\n')) >= 0) {
      const line = buf.slice(0, nl).trim();
      buf = buf.slice(nl + 1);
      if (!line) continue;
      let msg;
      try { msg = JSON.parse(line); } catch { output.write(json({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'parse error' } }) + '\n'); continue; }
      const res = await handle(msg);
      if (res) output.write(json(res) + '\n');
    }
  });
}

if (import.meta.url === pathToFileURL(process.argv[1] || '').href) serveStdio();
