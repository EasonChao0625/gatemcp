# gatemcp-audit

Zero-dependency CLI to audit MCP servers and configs against:
1. **OverServe (arXiv:2611.14808)** — 93.88x SaaS agent billing amplification loops
2. **Malicious MCP Credential Exfiltration (arXiv:2612.02513)** — Build B tool-description poisoning & leaked secrets
3. **Missing Authority Closure (arXiv:2611.24989)** — unbounded wallet/payment tools

## Usage

```bash
# Instant side-by-side vulnerable vs protected demo
npx gatemcp-audit --demo

# Static audit of MCP config JSON
npx gatemcp-audit --config ./mcp.json

# Active OverServe burst probe against your own HTTP MCP server
npx gatemcp-audit --url https://your-mcp.example.com/mcp
```
