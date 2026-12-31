# MoveGuard-MCP — Aptos Move 2.x Static Security Analyzer & MCP Server

**MIT Licensed** | Dedicated Single-Chain Aptos Security Public Good (`0` external npm dependencies)

MoveGuard-MCP is a zero-dependency Aptos Move 2.x static security analyzer, native OASIS SARIF `2.1.0` CI code-scanning reporter, and dedicated Streamable-HTTP Model Context Protocol (MCP) server built for `aptos move` CI, GitHub Code Scanning, Claude Code, Cursor, and Windsurf.

## Features

- **16 Aptos-Native Move 2.x Rules (`MG-01` – `MG-16`)**: Missing `&signer` authorization on privileged `entry` functions, exposed `SignerCapability`/`ExtendRef`/`MintRef`/`TransferRef`, unprotected on-chain upgrades (`code::publish_package_txn`), unsafe randomness test-and-abort hazards, unallowlisted generic `Coin<T>` entrypoints, `timestamp::now_seconds()` entropy, unchecked withdrawals, unbounded vector loops, and legacy `EventHandle` debt.
- **Zero-Dependency, Zero-Telemetry Posture**: `0` external npm packages, `0` outbound network calls, `0` secrets, and `0` user source code retention.
- **Dedicated Cloudflare Pages Functions MCP Endpoint (`https://moveguard-mcp.pages.dev/mcp`)**:
  - Tools: `list_moveguard_rules`, `audit_move_module`, `generate_move_sarif`
  - Hard `128 KB` body cap (`HTTP 413`), `GET /mcp -> HTTP 405 Allow: POST`, Strict-CSP `default-src 'none'`, and `/.well-known/mcp/server-card.json` (`2025-12-11` schema).

## Quick Start & Verification

```bash
# 1. Run built-in fixture self-test (17 findings / 16 rules on vulnerable_aptos_vault.move; 0 FP on hardened)
node cli/moveguard_cli.mjs --self-test

# 2. Audit an Aptos Move 2.x module or emit OASIS SARIF 2.1.0
node cli/moveguard_cli.mjs --audit fixtures/vulnerable_aptos_vault.move
node cli/moveguard_cli.mjs --sarif fixtures/vulnerable_aptos_vault.move

# 3. Verify public-export integrity, zero-taint hygiene, Strict-CSP, and full test suite
node cli/verify_moveguard_public_stage.mjs --verify-stage
node --test tests/test_moveguard_clean_public.mjs
```

## Grant Proposal & License

See `docs/APTOS_30K_CLEAN_PORTAL_APPLICATION.md` and `LICENSE` (MIT).
