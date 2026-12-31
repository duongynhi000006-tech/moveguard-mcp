#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/**
 * MoveGuard-MCP v1.0.0 Standalone CLI
 * Pure Node.js (>= 22) stdlib, zero external dependencies, MIT license.
 */

import fs from "node:fs";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";
import {
  ANALYZER_VERSION,
  MOVEGUARD_RULES,
  analyzeMoveSource,
  toSarif210,
} from "../lib/move_static_analyzer.mjs";
import { createMoveGuardHttpServer } from "../lib/moveguard_mcp_server.mjs";

const __filename = fileURLToPath(import.meta.url);
const STAGE_ROOT = path.resolve(path.dirname(__filename), "..");

const FORBIDDEN_PATH_TOKENS = ["kaggle", "token", "secret", "key", "env", "cred", "passwd"];
const PAID_GPU_ENV_KEYS = ["VAST_API_KEY", "RUNPOD_API_KEY", "LAMBDA_API_KEY"];
const SECRET_FLAG_RE = /--(api[-_]?key|token|secret|password|private[-_]?key)/i;

function failClosed(msg, code = 2) {
  const err = new Error(msg);
  err.exitCode = code;
  throw err;
}

function assertNoPaidGpuEnv() {
  for (const k of PAID_GPU_ENV_KEYS) {
    if (process.env[k] && String(process.env[k]).trim().length > 0) {
      failClosed(`PAID_GPU_ENV_FORBIDDEN:${k}`);
    }
  }
}

function assertSafeOutJson(outPath) {
  const resolved = path.resolve(outPath);
  const norm = resolved.replace(/\\/g, "/").toLowerCase();
  const relToStage = path.relative(STAGE_ROOT, resolved);
  if (relToStage === "" || (!relToStage.startsWith("..") && !path.isAbsolute(relToStage))) {
    failClosed("FAIL_CLOSED_OUT_JSON_INSIDE_STAGE_TREE");
  }
  for (const seg of norm.split("/").filter(Boolean)) {
    for (const tok of FORBIDDEN_PATH_TOKENS) {
      if (seg.includes(tok)) failClosed(`FAIL_CLOSED_FORBIDDEN_PATH_TOKEN:${seg}`);
    }
  }
  return resolved;
}

export function runSelfTest() {
  const vulnSrc = fs.readFileSync(path.join(STAGE_ROOT, "fixtures", "vulnerable_aptos_vault.move"), "utf8");
  const hardSrc = fs.readFileSync(path.join(STAGE_ROOT, "fixtures", "hardened_aptos_vault.move"), "utf8");
  const vulnRes = analyzeMoveSource(vulnSrc, { filename: "fixtures/vulnerable_aptos_vault.move" });
  const hardRes = analyzeMoveSource(hardSrc, { filename: "fixtures/hardened_aptos_vault.move" });
  const foundIds = new Set(vulnRes.findings.map((f) => f.rule_id));
  const missing = MOVEGUARD_RULES.map((r) => r.id).filter((id) => !foundIds.has(id));
  if (missing.length > 0) failClosed(`SELF_TEST_VULN_MISSED_RULES:${missing.join(",")}`);
  if (hardRes.findings_count !== 0 || hardRes.security_score !== 100) {
    failClosed(`SELF_TEST_HARDENED_FP:${JSON.stringify(hardRes.findings)}`);
  }
  const sarif = toSarif210(vulnRes);
  if (sarif.version !== "2.1.0" || sarif.runs[0].results.length !== vulnRes.findings_count) {
    failClosed("SELF_TEST_SARIF_MISMATCH");
  }
  return {
    ok: true,
    version: ANALYZER_VERSION,
    rules_total: MOVEGUARD_RULES.length,
    vulnerable_unique_rules_caught: foundIds.size,
    vulnerable_findings_count: vulnRes.findings_count,
    vulnerable_security_score: vulnRes.security_score,
    hardened_findings_count: hardRes.findings_count,
    hardened_security_score: hardRes.security_score,
    sarif_results: sarif.runs[0].results.length,
  };
}

function parseArgs(argv) {
  const seen = new Set();
  const opts = { mode: null, targetFile: null, outJson: null, port: 0 };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (SECRET_FLAG_RE.test(a)) failClosed(`SECRET_ARGV_FORBIDDEN:${a}`);
    if (seen.has(a)) failClosed(`DUPLICATE_FLAG:${a}`);
    seen.add(a);
    if (a === "--version") opts.mode = opts.mode ? failClosed("CONFLICTING_MODES") : "version";
    else if (a === "--self-test") opts.mode = opts.mode ? failClosed("CONFLICTING_MODES") : "self-test";
    else if (a === "--audit" || a === "--sarif") {
      opts.mode = opts.mode ? failClosed("CONFLICTING_MODES") : a.slice(2);
      const f = argv[i + 1];
      if (!f || f.startsWith("--")) failClosed(`MISSING_FILE_FOR_${a}`);
      opts.targetFile = f;
      i += 1;
    } else if (a === "--out-json") {
      const f = argv[i + 1];
      if (!f || f.startsWith("--")) failClosed("MISSING_OUT_JSON");
      opts.outJson = f;
      i += 1;
    } else if (a === "--serve-mcp") {
      opts.mode = opts.mode ? failClosed("CONFLICTING_MODES") : "serve-mcp";
    } else if (a === "--port") {
      const p = Number(argv[i + 1]);
      if (!Number.isInteger(p) || p < 0 || p > 65535) failClosed("INVALID_PORT");
      opts.port = p;
      i += 1;
    } else {
      failClosed(`UNKNOWN_ARGUMENT:${a}`);
    }
  }
  if (!opts.mode) failClosed("MODE_REQUIRED");
  return opts;
}

function main() {
  try {
    assertNoPaidGpuEnv();
    const opts = parseArgs(process.argv.slice(2));
    if (opts.mode === "serve-mcp") {
      const srv = createMoveGuardHttpServer();
      srv.listen(opts.port, "127.0.0.1", () => {
        const addr = srv.address();
        console.log(JSON.stringify({ ok: true, host: "127.0.0.1", port: addr.port, endpoint: `http://127.0.0.1:${addr.port}/mcp` }));
      });
      return;
    }
    let result;
    if (opts.mode === "version") {
      result = { kit: "moveguard-mcp", version: ANALYZER_VERSION, rules: MOVEGUARD_RULES.length };
    } else if (opts.mode === "self-test") {
      result = runSelfTest();
    } else if (opts.mode === "audit" || opts.mode === "sarif") {
      const src = fs.readFileSync(path.resolve(opts.targetFile), "utf8");
      const audit = analyzeMoveSource(src, { filename: path.basename(opts.targetFile) });
      result = opts.mode === "sarif" ? toSarif210(audit) : audit;
    }
    const text = JSON.stringify(result, null, 2) + "\n";
    if (opts.outJson) {
      const safePath = assertSafeOutJson(opts.outJson);
      fs.mkdirSync(path.dirname(safePath), { recursive: true });
      fs.writeFileSync(safePath, text, { encoding: "utf8", mode: 0o644 });
    }
    process.stdout.write(text);
  } catch (err) {
    console.error(err && err.message ? err.message : String(err));
    process.exitCode = err && Number.isInteger(err.exitCode) ? err.exitCode : 2;
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === __filename) {
  main();
}
