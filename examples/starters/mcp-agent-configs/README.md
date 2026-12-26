# Safe DeFi MCP Agent Configs (TxGuard + SwapRail)

Ready-to-paste MCP configurations connecting **both** live Streamable HTTP MCP servers as a unified safe DeFi stack:

- **TxGuard MCP:** `https://txguard.aiutino-sfida.workers.dev/mcp` (19 live tools verified: `batch_wallet_guard`, `wallet_guard`, `address_report`, `address_check`, `typed_data_report`, `typed_data_check`, `x402_check`, `tx_verdict`, `token_check`, `token_verdict`, `batch_token_verdict`, `tx_preflight`, `guard_report`, `x402_report`, `batch_guard_report`, `pump_check`, `address_screen`, `safe_swap`, `wallet_audit`)
- **SwapRail MCP:** `https://swaprail.aiutino-sfida.workers.dev/mcp` (8 live tools verified: `swap_quote`, `swap_build`, `swap_chains`, `swap_encode_call`, `swap_token_prices`, `swap_token_price`, `swap_pro_quote`, `swap_safe_build`)

## Included Config Snippets

| Client / Framework | File | Target Location |
|---|---|---|
| **Claude Desktop** | `claude-desktop.json` | `~/Library/Application Support/Claude/claude_desktop_config.json` (macOS) / `%APPDATA%\Claude\claude_desktop_config.json` (Windows) |
| **Cursor** | `cursor-mcp.json` | `.cursor/mcp.json` or `~/.cursor/mcp.json` |
| **Windsurf** | `windsurf-mcp.json` | `~/.codeium/windsurf/mcp_config.json` |
| **Cline** | `cline-mcp-settings.json` | VS Code Cline `cline_mcp_settings.json` |
| **OpenClaw** | `openclaw-config.json` | `~/.openclaw/openclaw.json` |
| **LangGraph & CrewAI** | `langgraph_crewai_mcp.py` | Import `load_langgraph_defi_tools()` or `build_crewai_defi_agent()` |

## Recommended Agent System Prompt Rule

> Always call TxGuard (`token_check` / `pump_check`, `address_check`, and `verdict` / `guard`) **before** signing any SwapRail calldata. Never sign or broadcast if TxGuard returns `BLOCK`.
