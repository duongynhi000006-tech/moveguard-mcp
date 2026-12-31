/**
 * MoveGuard-MCP v1.0.0 -- Loopback Streamable-HTTP (2025-03-26) MCP JSON-RPC 2.0 Server
 * Pure Node.js (>= 22) stdlib, zero external dependencies, MIT license.
 */

import http from "node:http";
import {
  ANALYZER_VERSION,
  MOVEGUARD_RULES,
  analyzeMoveSource,
  toSarif210,
} from "./move_static_analyzer.mjs";

export const MCP_PROTOCOL_VERSION = "2025-03-26";
export const MAX_REQUEST_BYTES = 131072;

export const MCP_TOOLS = Object.freeze([
  {
    name: "audit_move_module",
    description:
      "Run deterministic Aptos Move 2.x static security analysis (16 rules MG-01..MG-16) on Move source code.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["source"],
      properties: {
        source: { type: "string", minLength: 1, maxLength: 100000 },
        filename: { type: "string", maxLength: 120 },
      },
    },
  },
  {
    name: "generate_move_sarif",
    description: "Analyze Aptos Move 2.x source and emit a SARIF 2.1.0 report for GitHub Code Scanning / CI.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["source"],
      properties: {
        source: { type: "string", minLength: 1, maxLength: 100000 },
        filename: { type: "string", maxLength: 120 },
      },
    },
  },
  {
    name: "list_moveguard_rules",
    description: "List all 16 MoveGuard-MCP Aptos Move 2.x security rules with severity, CWE, and remediation.",
    inputSchema: { type: "object", additionalProperties: false, properties: {} },
  },
]);

export function handleMcpJsonRpc(payload) {
  if (!payload || typeof payload !== "object" || payload.jsonrpc !== "2.0" || typeof payload.method !== "string") {
    return { jsonrpc: "2.0", id: payload && payload.id !== undefined ? payload.id : null, error: { code: -32600, message: "Invalid JSON-RPC 2.0 request" } };
  }
  const id = payload.id ?? null;

  if (payload.method === "initialize") {
    return {
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: MCP_PROTOCOL_VERSION,
        capabilities: { tools: { listChanged: false } },
        serverInfo: { name: "moveguard-mcp", version: ANALYZER_VERSION },
      },
    };
  }
  if (payload.method === "notifications/initialized" || payload.method === "ping") {
    return { jsonrpc: "2.0", id, result: {} };
  }
  if (payload.method === "tools/list") {
    return { jsonrpc: "2.0", id, result: { tools: MCP_TOOLS } };
  }
  if (payload.method === "tools/call") {
    const params = payload.params && typeof payload.params === "object" ? payload.params : {};
    const toolName = params.name;
    const args = params.arguments && typeof params.arguments === "object" ? params.arguments : {};
    try {
      if (toolName === "list_moveguard_rules") {
        const data = { version: ANALYZER_VERSION, rules_count: MOVEGUARD_RULES.length, rules: MOVEGUARD_RULES };
        return { jsonrpc: "2.0", id, result: { content: [{ type: "text", text: JSON.stringify(data) }], structuredContent: data } };
      }
      if (toolName === "audit_move_module") {
        if (typeof args.source !== "string" || !args.source.trim()) {
          return { jsonrpc: "2.0", id, error: { code: -32602, message: "Missing non-empty 'source' string" } };
        }
        const filename = typeof args.filename === "string" && args.filename.trim() ? args.filename.trim().slice(0, 120) : "module.move";
        const audit = analyzeMoveSource(args.source, { filename });
        return { jsonrpc: "2.0", id, result: { content: [{ type: "text", text: JSON.stringify(audit) }], structuredContent: audit } };
      }
      if (toolName === "generate_move_sarif") {
        if (typeof args.source !== "string" || !args.source.trim()) {
          return { jsonrpc: "2.0", id, error: { code: -32602, message: "Missing non-empty 'source' string" } };
        }
        const filename = typeof args.filename === "string" && args.filename.trim() ? args.filename.trim().slice(0, 120) : "module.move";
        const sarif = toSarif210(analyzeMoveSource(args.source, { filename }));
        return { jsonrpc: "2.0", id, result: { content: [{ type: "text", text: JSON.stringify(sarif) }], structuredContent: sarif } };
      }
      return { jsonrpc: "2.0", id, error: { code: -32601, message: `Unknown tool: ${String(toolName)}` } };
    } catch (err) {
      return { jsonrpc: "2.0", id, error: { code: -32603, message: err && err.message ? err.message : "Tool execution error" } };
    }
  }
  return { jsonrpc: "2.0", id, error: { code: -32601, message: `Method not found: ${payload.method}` } };
}

const SECURITY_HEADERS = Object.freeze({
  "content-type": "application/json; charset=utf-8",
  "x-content-type-options": "nosniff",
  "x-frame-options": "DENY",
  "referrer-policy": "no-referrer",
  "cache-control": "no-store",
});

export function createMoveGuardHttpServer() {
  return http.createServer((req, res) => {
    const urlPath = (req.url || "/").split("?")[0];
    if (req.method === "GET" && urlPath === "/health") {
      res.writeHead(200, SECURITY_HEADERS);
      res.end(JSON.stringify({ ok: true, server: "moveguard-mcp", version: ANALYZER_VERSION, rules: MOVEGUARD_RULES.length }));
      return;
    }
    if (urlPath !== "/mcp") {
      res.writeHead(404, SECURITY_HEADERS);
      res.end(JSON.stringify({ error: "NOT_FOUND" }));
      return;
    }
    if (req.method !== "POST") {
      res.writeHead(405, { ...SECURITY_HEADERS, allow: "POST" });
      res.end(JSON.stringify({ error: "METHOD_NOT_ALLOWED" }));
      return;
    }
    const chunks = [];
    let total = 0;
    let exceeded = false;
    req.on("data", (chunk) => {
      total += chunk.length;
      if (total > MAX_REQUEST_BYTES) {
        exceeded = true;
        res.writeHead(413, SECURITY_HEADERS);
        res.end(JSON.stringify({ error: "PAYLOAD_TOO_LARGE", max_bytes: MAX_REQUEST_BYTES }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      if (exceeded) return;
      try {
        const parsed = JSON.parse(Buffer.concat(chunks).toString("utf8"));
        const resp = handleMcpJsonRpc(parsed);
        res.writeHead(200, SECURITY_HEADERS);
        res.end(JSON.stringify(resp));
      } catch (_e) {
        res.writeHead(400, SECURITY_HEADERS);
        res.end(JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } }));
      }
    });
  });
}
