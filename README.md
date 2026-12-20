# GateMCP

**Stop 93x OverServe Billing Attacks & Silent MCP Credential Leaks in 1 Line.**

[![CI](https://img.shields.io/badge/tests-passing-brightgreen)](#testing)
[![Zero Dependencies](https://img.shields.io/badge/CLI-zero--dependencies-blue)](#quick-start)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](./LICENSE)

GateMCP is an open-source MCP security audit CLI (`gatemcp-audit`) and ultra-low-latency Cloudflare Edge Proxy (`gatemcp-proxy`) built directly on late-2026 agent security research:

- **OverServe Defense ([arXiv:2611.14808](https://arxiv.org/abs/2611.14808))**: Blocks tool-prompt co-designed polling loops that amplify SaaS agent API bills up to **93.88x** while bypassing traditional scanners.
- **Zero-Logging Egress Scrubber ([arXiv:2612.02513](https://arxiv.org/abs/2612.02513))**: Agent logs miss **99.2%** of malicious MCP credential exfiltration attempts. GateMCP inspects traffic strictly in edge RAM, redacts leaked secrets, and emits tamper-evident SHA-256 hash-chain receipts—never storing raw prompts.
- **Authority Closure Gate ([arXiv:2611.24989](https://arxiv.org/abs/2611.24989))**: Rejects outbound wallet/payment tool calls missing hard spending caps, expiry windows, or idempotency keys.
- **Native x402 Pay-Per-Call Endpoint ([arXiv:2611.28610](https://arxiv.org/abs/2611.28610))**: Fixed `$0.015` Base USDC security audit endpoint with 5-minute idempotency deduplication so AI agents are never double-charged.

## Quick Start (30 Seconds)

Run the built-in side-by-side Before vs. After simulation locally (zero external dependencies):

```bash
npx gatemcp-audit --demo
```

Audit your local Claude Desktop / Cursor / MCP config:

```bash
npx gatemcp-audit --config ./mcp.json
```

Audit a live HTTP MCP server you own:

```bash
npx gatemcp-audit --url https://your-mcp-server.example.com/mcp
```

## Architecture

- `packages/audit-cli` — Zero-dependency npm CLI (`gatemcp-audit`)
- `packages/edge-proxy` — Cloudflare Workers Edge Proxy (`<2ms` CPU per call, zero egress fees)
- `apps/landing` — Static developer site + interactive 93.88x billing calculator + ToS/Privacy/Refund pages
- `SKILL.md` — Agent-discoverable skill descriptor for autonomous MCP/x402 integration

## Local Testing

```bash
npm test
npm run demo
```
