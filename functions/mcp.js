// SPDX-License-Identifier: MIT
/**
 * Cloudflare Pages Function — POST https://moveguard-mcp.pages.dev/mcp
 * Dedicated Aptos-only Streamable-HTTP JSON-RPC 2.0 MCP endpoint.
 * Exposes strictly: audit_move_module, generate_move_sarif, list_moveguard_rules.
 * Zero cross-chain tools, zero outbound network calls, zero user code retention, 128 KB cap.
 */

import { handleMcpJsonRpc } from "../lib/moveguard_mcp_server.mjs";

const MAX_BODY_BYTES = 128 * 1024;

function jsonResponse(status, obj, extraHeaders = {}) {
  return new Response(JSON.stringify(obj) + "\n", {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      "x-content-type-options": "nosniff",
      "x-frame-options": "DENY",
      "referrer-policy": "no-referrer",
      ...extraHeaders,
    },
  });
}

export function onRequestGet() {
  return jsonResponse(
    405,
    { error: "Method Not Allowed: send JSON-RPC 2.0 POST requests to /mcp" },
    { allow: "POST" }
  );
}

export async function onRequestPost(context) {
  const { request } = context;
  const contentLen = Number(request.headers.get("content-length") || "0");
  if (contentLen > MAX_BODY_BYTES) {
    return jsonResponse(413, { jsonrpc: "2.0", id: null, error: { code: -32600, message: "Payload exceeds 128 KB limit" } });
  }
  const raw = await request.text();
  if (new TextEncoder().encode(raw).length > MAX_BODY_BYTES) {
    return jsonResponse(413, { jsonrpc: "2.0", id: null, error: { code: -32600, message: "Payload exceeds 128 KB limit" } });
  }
  let payload;
  try {
    payload = JSON.parse(raw);
  } catch {
    return jsonResponse(400, { jsonrpc: "2.0", id: null, error: { code: -32700, message: "Invalid JSON" } });
  }
  const result = handleMcpJsonRpc(payload);
  return jsonResponse(200, result);
}
