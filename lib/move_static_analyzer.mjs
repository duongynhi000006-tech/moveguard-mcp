/**
 * MoveGuard-MCP v1.0.0 -- Deterministic Aptos Move 2.x Static Security Analyzer
 * Pure Node.js (>= 22) stdlib, zero external dependencies, MIT license.
 *
 * Implements 16 Aptos / Move 2.x security detectors (MG-01..MG-16) with comment-aware
 * stripping, exact 1-based line reporting, and SARIF 2.1.0 export.
 */

export const ANALYZER_VERSION = "1.0.0";

export const MOVEGUARD_RULES = Object.freeze([
  {
    id: "MG-01",
    severity: "CRITICAL",
    cwe: "CWE-284",
    title: "Privileged Entry Function Missing Signer Authorization",
    remediation: "Verify signer::address_of(account) == config.admin via assert! before mutating privileged state.",
  },
  {
    id: "MG-02",
    severity: "CRITICAL",
    cwe: "CWE-284",
    title: "Public Exposure of SignerCapability / ExtendRef / MintRef / TransferRef",
    remediation: "Never return capability or object ref types from public functions; store them privately inside module resources.",
  },
  {
    id: "MG-03",
    severity: "CRITICAL",
    cwe: "CWE-284",
    title: "Unprotected On-Chain Package Upgrade (code::publish_package_txn)",
    remediation: "Restrict code::publish_package_txn to a governance/admin signer check.",
  },
  {
    id: "MG-04",
    severity: "HIGH",
    cwe: "CWE-840",
    title: "Generic Coin<T> Entrypoint Missing Type Allowlist Validation",
    remediation: "Validate generic CoinType via type_info::type_of<CoinType>() against a registered pool/vault allowlist.",
  },
  {
    id: "MG-05",
    severity: "HIGH",
    cwe: "CWE-284",
    title: "Unrestricted borrow_global_mut on Privileged Global Resource",
    remediation: "Guard borrow_global_mut on AdminConfig / Treasury / VaultConfig with an explicit signer::address_of authorization check.",
  },
  {
    id: "MG-06",
    severity: "HIGH",
    cwe: "CWE-362",
    title: "Unchecked Withdrawal Amount (Missing amount > 0 Guard)",
    remediation: "Assert amount > 0 and verify sufficient balance before calling coin::withdraw or primary_fungible_store::withdraw.",
  },
  {
    id: "MG-07",
    severity: "HIGH",
    cwe: "CWE-330",
    title: "Weak On-Chain Randomness Using Block Timestamp",
    remediation: "Use Aptos native aptos_framework::randomness inside a private entry function instead of timestamp::now_seconds()/now_microseconds().",
  },
  {
    id: "MG-08",
    severity: "HIGH",
    cwe: "CWE-284",
    title: "Public Randomness Entrypoint / #[lint::allow_unsafe_randomness] Bypass",
    remediation: "Remove #[lint::allow_unsafe_randomness] on public functions and declare #[randomness] functions strictly as private `entry fun` to prevent test-and-abort exploits.",
  },
  {
    id: "MG-09",
    severity: "HIGH",
    cwe: "CWE-798",
    title: "Hardcoded Private Key or Secret Constant in Move Source",
    remediation: "Remove hardcoded secret/private-key hex literals from Move modules; authenticate signers via Aptos accounts.",
  },
  {
    id: "MG-10",
    severity: "MEDIUM",
    cwe: "CWE-20",
    title: "Missing Zero-Address Validation (@0x0) on Address Setter",
    remediation: "Assert new_addr != @0x0 before writing an admin, treasury, or recipient address to global storage.",
  },
  {
    id: "MG-11",
    severity: "MEDIUM",
    cwe: "CWE-400",
    title: "Unbounded Vector Loop Gas Exhaustion DoS",
    remediation: "Bound vector iterations with an explicit MAX_BATCH / pagination cap to prevent out-of-gas lockups.",
  },
  {
    id: "MG-12",
    severity: "MEDIUM",
    cwe: "CWE-682",
    title: "Integer Precision Loss: Division Before Multiplication",
    remediation: "Multiply before dividing (widening to u128/u256 if needed) to avoid integer truncation loss.",
  },
  {
    id: "MG-13",
    severity: "MEDIUM",
    cwe: "CWE-20",
    title: "Aptos Object Mutation Missing object::is_owner Verification",
    remediation: "Verify object::is_owner(obj, signer::address_of(caller)) before mutating an Object<T> resource.",
  },
  {
    id: "MG-14",
    severity: "MEDIUM",
    cwe: "CWE-754",
    title: "move_from<T> Called Without Prior exists<T> Guard",
    remediation: "Check assert!(exists<T>(addr), E_NOT_FOUND) before calling move_from<T>(addr) to emit explicit error codes.",
  },
  {
    id: "MG-15",
    severity: "LOW",
    cwe: "CWE-778",
    title: "Privileged State Mutation Missing event::emit(...) Audit Trail",
    remediation: "Emit an Aptos Move 2.x module event via event::emit(...) on every critical admin/config update.",
  },
  {
    id: "MG-16",
    severity: "LOW",
    cwe: "CWE-477",
    title: "Deprecated EventHandle / event::emit_event Pattern",
    remediation: "Migrate legacy EventHandle / event::emit_event to Move 2.x #[event] structs and event::emit(...).",
  },
]);

const RULE_BY_ID = new Map(MOVEGUARD_RULES.map((r) => [r.id, r]));
const SEVERITY_PENALTY = Object.freeze({ CRITICAL: 20, HIGH: 10, MEDIUM: 5, LOW: 2 });
const SARIF_LEVEL = Object.freeze({ CRITICAL: "error", HIGH: "error", MEDIUM: "warning", LOW: "note" });

export function stripMoveCommentsPreserveLines(source) {
  const s = String(source ?? "").replace(/\r\n/g, "\n");
  let out = "";
  let i = 0;
  let inStr = false;
  while (i < s.length) {
    const ch = s[i];
    const next = s[i + 1];
    if (inStr) {
      out += ch;
      if (ch === "\\" && i + 1 < s.length) {
        out += next;
        i += 2;
        continue;
      }
      if (ch === '"') inStr = false;
      i += 1;
      continue;
    }
    if (ch === '"') {
      inStr = true;
      out += ch;
      i += 1;
      continue;
    }
    if (ch === "/" && next === "/") {
      while (i < s.length && s[i] !== "\n") i += 1;
      continue;
    }
    if (ch === "/" && next === "*") {
      i += 2;
      while (i < s.length && !(s[i] === "*" && s[i + 1] === "/")) {
        out += s[i] === "\n" ? "\n" : " ";
        i += 1;
      }
      if (i < s.length) i += 2;
      continue;
    }
    out += ch;
    i += 1;
  }
  return out;
}

export function extractMoveFunctions(cleanSource) {
  const lines = cleanSource.split("\n");
  const funcs = [];

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    const m = line.match(/\b((?:public(?:\([^)]*\))?\s+)?(?:entry\s+)?)fun\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*(?:<[^>]*>)?\s*\(/);
    if (!m) continue;
    const modifiers = (m[1] || "").trim();
    const name = m[2];

    const attrs = [];
    for (let k = i - 1; k >= Math.max(0, i - 6); k -= 1) {
      const t = lines[k].trim();
      if (t.startsWith("#[")) attrs.unshift(t);
      else if (t === "") continue;
      else break;
    }

    let braceLine = i;
    let sigBuf = "";
    let foundOpen = false;
    let isDeclOnly = false;
    for (let j = i; j < Math.min(lines.length, i + 12); j += 1) {
      sigBuf += (j > i ? "\n" : "") + lines[j];
      const openIdx = lines[j].indexOf("{");
      const semiIdx = lines[j].indexOf(";");
      if (semiIdx !== -1 && (openIdx === -1 || semiIdx < openIdx)) {
        isDeclOnly = true;
        break;
      }
      if (openIdx !== -1) {
        braceLine = j;
        foundOpen = true;
        break;
      }
    }
    if (isDeclOnly || !foundOpen) continue;

    let depth = 0;
    let endLine = braceLine;
    let started = false;
    for (let j = braceLine; j < lines.length; j += 1) {
      for (const ch of lines[j]) {
        if (ch === "{") {
          depth += 1;
          started = true;
        } else if (ch === "}") {
          depth -= 1;
        }
      }
      endLine = j;
      if (started && depth <= 0) break;
    }

    const bodyLines = lines.slice(i, endLine + 1);
    funcs.push({
      name,
      modifiers,
      isPublic: /\bpublic\b/.test(modifiers) && !/\bpublic\s*\(\s*package\s*\)/.test(modifiers) && !/\bpublic\s*\(\s*friend\s*\)/.test(modifiers),
      isEntry: /\bentry\b/.test(modifiers),
      attrs,
      startLine: i + 1,
      endLine: endLine + 1,
      signature: sigBuf.split("{")[0].trim(),
      body: bodyLines.join("\n"),
      bodyLines,
    });
  }
  return funcs;
}

function hasSignerAuth(body) {
  return (
    /signer::address_of\s*\([^)]+\)/.test(body) &&
    /\bassert!\s*\([^;\n]*(?:admin|owner|governance|authority|@)/.test(body)
  ) || /\bassert_is_admin\s*\(|\bassert_only_owner\s*\(|\bonly_admin\s*\(/.test(body);
}

function lineOfPattern(fn, regex) {
  for (let idx = 0; idx < fn.bodyLines.length; idx += 1) {
    if (regex.test(fn.bodyLines[idx])) {
      return { line: fn.startLine + idx, snippet: fn.bodyLines[idx].trim().slice(0, 140) };
    }
  }
  return { line: fn.startLine, snippet: fn.bodyLines[0].trim().slice(0, 140) };
}

export function analyzeMoveSource(source, { filename = "module.move" } = {}) {
  if (typeof source !== "string" || source.trim().length === 0) {
    throw new Error("FAIL_CLOSED_EMPTY_MOVE_SOURCE");
  }
  const clean = stripMoveCommentsPreserveLines(source);
  const lines = clean.split("\n");
  const funcs = extractMoveFunctions(clean);
  const findings = [];
  const seen = new Set();

  function addFinding(ruleId, line, snippet, detail) {
    const key = `${ruleId}:${line}`;
    if (seen.has(key)) return;
    seen.add(key);
    const meta = RULE_BY_ID.get(ruleId);
    findings.push({
      rule_id: meta.id,
      severity: meta.severity,
      cwe: meta.cwe,
      title: meta.title,
      file: filename,
      line,
      snippet: String(snippet || "").trim().slice(0, 160),
      detail,
      remediation: meta.remediation,
    });
  }

  // Whole-file checks: MG-09 (hardcoded secret), MG-16 (deprecated EventHandle / emit_event)
  for (let idx = 0; idx < lines.length; idx += 1) {
    const ln = lines[idx];
    const lineNo = idx + 1;
    if (/\b(?:PRIVATE_KEY|SIGNER_SECRET|ADMIN_SECRET|SEED_PHRASE)\b[^=\n]*=\s*(?:x"[a-fA-F0-9]{16,}"|b"[^"]{12,}"|0x[a-fA-F0-9]{16,})/i.test(ln)) {
      addFinding("MG-09", lineNo, ln, "Hardcoded secret/private-key constant detected in Move module source.");
    }
    if (/\b(?:event::EventHandle|event::emit_event)\b/.test(ln)) {
      addFinding("MG-16", lineNo, ln, "Deprecated EventHandle / event::emit_event pattern used instead of Move 2.x #[event] + event::emit.");
    }
  }

  const PRIVILEGED_FN_RE = /^(?:set_admin|set_owner|set_fee|upgrade_package|withdraw_treasury|mint_tokens|pause|unpause|sweep_funds)$/i;

  for (const fn of funcs) {
    const b = fn.body;
    const hasRandomnessAttr = fn.attrs.some((a) => /#\[\s*randomness\s*\]/.test(a));
    const hasAllowUnsafeRandomnessAttr = fn.attrs.some((a) => /#\[\s*lint::allow_unsafe_randomness\s*\]/.test(a));
    const callsAptosRandomness = /\brandomness::[a-zA-Z0-9_]+\s*\(/.test(b);

    // MG-01: Privileged entry function missing signer authorization
    if (PRIVILEGED_FN_RE.test(fn.name) && (fn.isEntry || fn.isPublic) && !hasSignerAuth(b)) {
      addFinding("MG-01", fn.startLine, fn.bodyLines[0], `Privileged function '${fn.name}' lacks signer::address_of admin authorization.`);
    }

    // MG-02: Public exposure of SignerCapability / ExtendRef / MintRef / TransferRef / BurnRef
    if (fn.isPublic && /:\s*(?:&?\s*(?:account::)?SignerCapability|(?:object::)?ExtendRef|(?:object::)?TransferRef|(?:fungible_asset::)?MintRef|(?:fungible_asset::)?BurnRef)\b/.test(fn.signature)) {
      addFinding("MG-02", fn.startLine, fn.bodyLines[0], `Public function '${fn.name}' exposes a privileged capability or object Ref in its return type.`);
    }

    // MG-03: Unprotected code::publish_package_txn
    if (/\bcode::publish_package_txn\s*\(/.test(b) && !hasSignerAuth(b)) {
      const hit = lineOfPattern(fn, /\bcode::publish_package_txn\s*\(/);
      addFinding("MG-03", hit.line, hit.snippet, `Function '${fn.name}' invokes code::publish_package_txn without admin signer verification.`);
    }

    // MG-04: Generic Coin<T> entrypoint missing type_info::type_of validation
    if ((fn.isPublic || fn.isEntry) && /<\s*[A-Z][a-zA-Z0-9_]*\s*(?:,\s*[A-Z][a-zA-Z0-9_]*\s*)*>/.test(fn.signature) && /\b(?:coin::|Coin<)/.test(b)) {
      const validatesType = /\btype_info::type_of\b|\bis_allowed_coin\b|\bverify_coin_type\b/.test(b);
      if (!validatesType) {
        addFinding("MG-04", fn.startLine, fn.bodyLines[0], `Generic Coin function '${fn.name}' does not validate CoinType via type_info::type_of.`);
      }
    }

    // MG-05: Unrestricted borrow_global_mut on AdminConfig/Treasury/VaultConfig
    if ((fn.isPublic || fn.isEntry) && /\bborrow_global_mut\s*<\s*(?:AdminConfig|Treasury|VaultConfig|ProtocolConfig)\s*>/.test(b) && !hasSignerAuth(b)) {
      const hit = lineOfPattern(fn, /\bborrow_global_mut\s*</);
      addFinding("MG-05", hit.line, hit.snippet, `Function '${fn.name}' mutates privileged global resource via borrow_global_mut without signer auth.`);
    }

    // MG-06: Unchecked coin::withdraw / primary_fungible_store::withdraw amount
    if (/\b(?:coin::withdraw|primary_fungible_store::withdraw)\s*(?:<[^>]*>)?\s*\(/.test(b)) {
      const checksAmt = /\bassert!\s*\([^)]*\bamount\s*>\s*0\b/.test(b);
      if (!checksAmt) {
        const hit = lineOfPattern(fn, /\b(?:coin::withdraw|primary_fungible_store::withdraw)/);
        addFinding("MG-06", hit.line, hit.snippet, `Withdrawal in '${fn.name}' lacks explicit assert!(amount > 0, ...) check.`);
      }
    }

    // MG-07: Weak randomness via timestamp::now_seconds / now_microseconds
    if (/\btimestamp::now_(?:seconds|microseconds)\s*\(\s*\)/.test(b) && (/%|\brandom\b|\bwinner\b|\blottery\b|\bseed\b/i.test(b))) {
      const hit = lineOfPattern(fn, /\btimestamp::now_(?:seconds|microseconds)/);
      addFinding("MG-07", hit.line, hit.snippet, `Function '${fn.name}' derives randomness/selection from manipulable block timestamp.`);
    }

    // MG-08: Public randomness entrypoint (#[lint::allow_unsafe_randomness] bypass or #[randomness] on public fun)
    if (fn.isPublic && (hasAllowUnsafeRandomnessAttr || hasRandomnessAttr || callsAptosRandomness)) {
      const reason = hasAllowUnsafeRandomnessAttr
        ? "uses #[lint::allow_unsafe_randomness] on a public function"
        : hasRandomnessAttr
          ? "declares #[randomness] on a public function"
          : "invokes aptos_framework::randomness inside a public function";
      addFinding("MG-08", fn.startLine, fn.bodyLines[0], `Function '${fn.name}' ${reason} (vulnerable to test-and-abort; must be private entry fun).`);
    }

    // MG-10: Missing @0x0 check on address parameter written into resource
    const addrParams = [...fn.signature.matchAll(/\b([a-zA-Z_][a-zA-Z0-9_]*)\s*:\s*address\b/g)].map((m) => m[1]);
    if (addrParams.length > 0 && /\b(?:admin|owner|treasury|recipient)\s*=/.test(b)) {
      for (const ap of addrParams) {
        const assigned = new RegExp(`=\\s*${ap}\\b`).test(b);
        const validated = new RegExp(`\\b${ap}\\s*!=\\s*@0x0\\b`).test(b);
        if (assigned && !validated) {
          const hit = lineOfPattern(fn, new RegExp(`=\\s*${ap}\\b`));
          addFinding("MG-10", hit.line, hit.snippet, `Address parameter '${ap}' assigned to storage without != @0x0 check in '${fn.name}'.`);
          break;
        }
      }
    }

    // MG-11: Unbounded vector loop DoS
    if (/\bwhile\s*\([^)]*vector::length\s*\(/.test(b) && !/\b(?:MAX_BATCH|max_items|limit|cap)\b/i.test(b)) {
      const hit = lineOfPattern(fn, /\bwhile\s*\(/);
      addFinding("MG-11", hit.line, hit.snippet, `Unbounded vector::length loop in '${fn.name}' without MAX_BATCH cap.`);
    }

    // MG-12: Precision loss division before multiplication
    if (/(?:\([^()\n]+\/[^()\n]+\)\s*\*|\b[a-zA-Z_][a-zA-Z0-9_]*\s*\/\s*[a-zA-Z0-9_]+\s*\*\s*[a-zA-Z0-9_]+)/.test(b)) {
      const hit = lineOfPattern(fn, /(?:\([^()\n]+\/[^()\n]+\)\s*\*|\b[a-zA-Z_][a-zA-Z0-9_]*\s*\/\s*[a-zA-Z0-9_]+\s*\*\s*[a-zA-Z0-9_]+)/);
      addFinding("MG-12", hit.line, hit.snippet, `Division before multiplication in '${fn.name}' risks integer truncation loss.`);
    }

    // MG-13: Aptos Object<T> mutation missing object::is_owner check
    if (/\bObject\s*</.test(fn.signature) && /\bborrow_global_mut\s*</.test(b) && !/\bobject::is_owner\s*\(/.test(b)) {
      const hit = lineOfPattern(fn, /\bborrow_global_mut\s*</);
      addFinding("MG-13", hit.line, hit.snippet, `Function '${fn.name}' mutates Object<T> state without verifying object::is_owner.`);
    }

    // MG-14: move_from<T> without prior exists<T> check
    if (/\bmove_from\s*</.test(b) && !/\bexists\s*</.test(b)) {
      const hit = lineOfPattern(fn, /\bmove_from\s*</);
      addFinding("MG-14", hit.line, hit.snippet, `move_from<T> invoked in '${fn.name}' without prior exists<T> guard.`);
    }

    // MG-15: Privileged mutation missing event::emit
    if (PRIVILEGED_FN_RE.test(fn.name) && /\bborrow_global_mut\s*</.test(b) && !/\bevent::emit\s*\(/.test(b)) {
      addFinding("MG-15", fn.startLine, fn.bodyLines[0], `Privileged mutation in '${fn.name}' omits Move 2.x event::emit(...) audit event.`);
    }
  }

  findings.sort((a, b) => (a.line - b.line) || (a.rule_id < b.rule_id ? -1 : 1));
  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  let penalty = 0;
  for (const f of findings) {
    counts[f.severity] += 1;
    penalty += SEVERITY_PENALTY[f.severity];
  }
  const securityScore = Math.max(0, 100 - penalty);

  return {
    analyzer: "MoveGuard-MCP",
    version: ANALYZER_VERSION,
    file: filename,
    lines_scanned: lines.length,
    functions_scanned: funcs.length,
    rules_total: MOVEGUARD_RULES.length,
    findings_count: findings.length,
    severity_counts: counts,
    security_score: securityScore,
    status: findings.length === 0 ? "PASS_CLEAN" : counts.CRITICAL > 0 ? "FAIL_CRITICAL" : "WARN_FINDINGS",
    findings,
  };
}

export function toSarif210(auditResult) {
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "MoveGuard-MCP",
            version: ANALYZER_VERSION,
            informationUri: "https://github.com/duongynhi000006-tech/moveguard-mcp",
            rules: MOVEGUARD_RULES.map((r) => ({
              id: r.id,
              name: r.title,
              shortDescription: { text: r.title },
              help: { text: r.remediation },
              properties: { severity: r.severity, cwe: r.cwe },
            })),
          },
        },
        results: auditResult.findings.map((f) => ({
          ruleId: f.rule_id,
          level: SARIF_LEVEL[f.severity] || "warning",
          message: { text: `${f.title}: ${f.detail}` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.file },
                region: { startLine: f.line },
              },
            },
          ],
        })),
      },
    ],
  };
}
