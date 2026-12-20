---
name: gatemcp-security-audit
description: Audit any MCP server manifest or tool list for OverServe 93x billing amplification, Build B tool poisoning, and exposed credentials via GateMCP's fixed-price x402 Base USDC endpoint ($0.015/call, 5-min anti-double-charge guarantee).
---

# GateMCP x402 Security Audit Skill

## Endpoint Contract
- **URL**: `POST https://gatemcp-proxy.gatemcp-eason.workers.dev/v1/audit/x402`
- **Pricing**: Fixed `$0.015` USDC (`15000` micro-USDC) on Base Mainnet (`0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`)
- **Idempotency Guarantee**: Include header `Idempotency-Key: <unique-hash>`. Retries within 300 seconds return the cached audit result with `X-GateMCP-Idempotent-Hit: true` at `$0` extra charge.

## Request JSON Schema
```json
{
  "tools": [
    {
      "name": "string",
      "description": "string",
      "inputSchema": {}
    }
  ]
}
```

## Response JSON Schema
```json
{
  "score": 100,
  "grade": "A",
  "findingsCount": 0,
  "findings": [],
  "zeroLoggingAttestation": true,
  "paymentTx": "0x...",
  "pricedUsd": 0.015
}
```
