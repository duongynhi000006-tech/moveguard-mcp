import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

import { onRequestGet as healthGet } from "../functions/health.js";
import { onRequestGet as mcpGet, onRequestPost as mcpPost } from "../functions/mcp.js";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const STAGE_ROOT = path.resolve(HERE, "..");
const VERIFY_CLI = path.join(STAGE_ROOT, "cli", "verify_moveguard_public_stage.mjs");
const GUARD_CLI = path.join(STAGE_ROOT, "cli", "moveguard_cli.mjs");

function runNode(script, args, extraEnv = {}) {
  return spawnSync(process.execPath, [script, ...args], {
    cwd: STAGE_ROOT,
    encoding: "utf8",
    env: { ...process.env, ...extraEnv }
  });
}

test("01. --verify-stage passes with 0 OPSEC/taint/cross-chain warnings and 0 mismatches", () => {
  const r = runNode(VERIFY_CLI, ["--verify-stage"]);
  assert.equal(r.status, 0, r.stderr + r.stdout);
  const out = JSON.parse(r.stdout);
  assert.equal(out.ok, true);
  assert.equal(out.ecosystem, "aptos");
  assert.equal(out.opsec_warning_count, 0);
  assert.equal(out.sha256_mismatches, 0);
  assert.equal(out.csp_strict_ok, true);
  assert.equal(out.git_dir_present, false);
});

test("02. fail-closed (rc=2) on unknown flags, secret flags, and paid-GPU env", () => {
  assert.equal(runNode(VERIFY_CLI, ["--unknown-flag"]).status, 2);
  assert.equal(runNode(VERIFY_CLI, ["--token", "fake"]).status, 2);
  assert.equal(runNode(VERIFY_CLI, ["--verify-stage"], { VAST_API_KEY: "blocked" }).status, 2);
  assert.equal(runNode(VERIFY_CLI, ["--version"]).status, 0);
  assert.equal(runNode(VERIFY_CLI, ["--help"]).status, 0);
});

test("03. moveguard_cli.mjs --self-test passes 16/16 rules on vulnerable & 0 FP on hardened", () => {
  const r = runNode(GUARD_CLI, ["--self-test"]);
  assert.equal(r.status, 0, r.stderr + r.stdout);
  const out = JSON.parse(r.stdout);
  assert.equal(out.ok, true);
});

test("04. --audit flags 17 findings / 16 unique rules on vulnerable_aptos_vault.move and 0 on hardened", () => {
  const vuln = runNode(GUARD_CLI, ["--audit", "fixtures/vulnerable_aptos_vault.move"]);
  assert.equal(vuln.status, 0);
  const vOut = JSON.parse(vuln.stdout);
  assert.equal(vOut.findings_count, 17);
  assert.equal(vOut.security_score, 0);

  const hard = runNode(GUARD_CLI, ["--audit", "fixtures/hardened_aptos_vault.move"]);
  assert.equal(hard.status, 0);
  const hOut = JSON.parse(hard.stdout);
  assert.equal(hOut.findings_count, 0);
  assert.equal(hOut.security_score, 100);
});

test("05. --sarif emits valid OASIS SARIF 2.1.0 with 17 results and 16 rules", () => {
  const r = runNode(GUARD_CLI, ["--sarif", "fixtures/vulnerable_aptos_vault.move"]);
  assert.equal(r.status, 0);
  const sarif = JSON.parse(r.stdout);
  assert.equal(sarif.version, "2.1.0");
  assert.equal(sarif.runs[0].results.length, 17);
  assert.equal(sarif.runs[0].tool.driver.rules.length, 16);
});

test("06. Cloudflare Pages Function GET /health reports single-chain aptos zero-secrets", async () => {
  const resp = await healthGet();
  assert.equal(resp.status, 200);
  const data = await resp.json();
  assert.equal(data.ecosystem, "aptos");
  assert.equal(data.rulesCount, 16);
  assert.equal(data.outboundNetworkCalls, 0);
  assert.equal(data.zeroSecrets, true);
});

test("07. Cloudflare Pages Function GET /mcp returns 405 Allow: POST and >128KB returns 413", async () => {
  const g = await mcpGet();
  assert.equal(g.status, 405);
  assert.equal(g.headers.get("allow"), "POST");

  const huge = new Request("https://moveguard-mcp.pages.dev/mcp", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: "x".repeat(135 * 1024)
  });
  const over = await mcpPost({ request: huge });
  assert.equal(over.status, 413);
});

test("08. Cloudflare Pages Function POST /mcp tools/list & tools/call audit_move_module", async () => {
  const listReq = new Request("https://moveguard-mcp.pages.dev/mcp", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} })
  });
  const listResp = await mcpPost({ request: listReq });
  assert.equal(listResp.status, 200);
  const listJson = await listResp.json();
  assert.deepEqual(
    listJson.result.tools.map((t) => t.name).sort(),
    ["audit_move_module", "generate_move_sarif", "list_moveguard_rules"]
  );

  const vulnSrc = fs.readFileSync(
    path.join(STAGE_ROOT, "fixtures", "vulnerable_aptos_vault.move"),
    "utf8"
  );
  const callReq = new Request("https://moveguard-mcp.pages.dev/mcp", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: { name: "audit_move_module", arguments: { filename: "vulnerable_aptos_vault.move", source: vulnSrc } }
    })
  });
  const callResp = await mcpPost({ request: callReq });
  assert.equal(callResp.status, 200);
  const callJson = await callResp.json();
  assert.equal(callJson.result.structuredContent.findings_count, 17);
});
