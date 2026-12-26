"""Connect both TxGuard + SwapRail MCP servers to LangGraph or CrewAI as a single safe DeFi stack."""
from __future__ import annotations

import asyncio
import os

TXGUARD_MCP_URL = "https://txguard.aiutino-sfida.workers.dev/mcp"
SWAPRAIL_MCP_URL = "https://swaprail.aiutino-sfida.workers.dev/mcp"


async def load_langgraph_defi_tools():
    """Requires: pip install langchain-mcp-adapters langgraph"""
    from langchain_mcp_adapters.client import MultiServerMCPClient

    headers = {}
    if os.getenv("TXGUARD_API_KEY"):
        headers["X-TxGuard-Key"] = os.environ["TXGUARD_API_KEY"]

    client = MultiServerMCPClient(
        {
            "txguard": {
                "transport": "streamable_http",
                "url": TXGUARD_MCP_URL,
                "headers": headers,
            },
            "swaprail": {
                "transport": "streamable_http",
                "url": SWAPRAIL_MCP_URL,
            },
        }
    )
    return await client.get_tools()


def build_crewai_defi_agent(llm):
    """Requires: pip install crewai crewai-tools mcp"""
    from crewai import Agent
    from crewai_tools import MCPServerAdapter

    txguard_params = {
        "url": TXGUARD_MCP_URL,
        "transport": "streamable-http",
    }
    swaprail_params = {
        "url": SWAPRAIL_MCP_URL,
        "transport": "streamable-http",
    }
    with MCPServerAdapter(txguard_params) as tx_tools, MCPServerAdapter(swaprail_params) as sr_tools:
        return Agent(
            role="Safe Base DeFi Execution Agent",
            goal="Screen every token, address, and unsigned transaction with TxGuard before building swaps on SwapRail.",
            backstory="Refuses to sign any transaction if TxGuard returns BLOCK or if the EIP-191 attestation is missing.",
            tools=[*tx_tools, *sr_tools],
            llm=llm,
        )


if __name__ == "__main__":
    print("LangGraph + CrewAI MCP config module ready.")
    print("  TxGuard MCP: ", TXGUARD_MCP_URL)
    print("  SwapRail MCP:", SWAPRAIL_MCP_URL)
