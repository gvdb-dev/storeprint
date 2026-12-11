"""The MCP server: ``storeprint-mcp`` on the command line, over standard input and output."""
from __future__ import annotations

import functools
import sys
from typing import Optional

from .agent_tools import StoreprintError, StoreTools

INSTRUCTIONS = ('Finds out what an online store runs on, from its public pages, and which email service sent a message. '
                'Look up only the stores the user asks about, one at a time.')


def build_server(tools: Optional[StoreTools] = None):
    try:                                                    # mcp 2.x
        from mcp.server.mcpserver import MCPServer as Server
        from mcp.server.mcpserver.exceptions import ToolError
    except ImportError:                                     # mcp 1.x
        from mcp.server.fastmcp import FastMCP as Server
        from mcp.server.fastmcp.exceptions import ToolError

    def plain_errors(fn):
        @functools.wraps(fn)
        async def call(*args, **kwargs):
            try:
                return await fn(*args, **kwargs)
            except StoreprintError as e:
                raise ToolError(str(e)) from None
        return call

    server = Server('storeprint', instructions=INSTRUCTIONS)
    for fn in (tools or StoreTools()).all():
        server.tool()(plain_errors(fn))
    return server


def main() -> None:
    try:
        server = build_server()
    except ModuleNotFoundError as e:
        if (e.name or '').split('.')[0] != 'mcp':
            raise
        sys.exit('storeprint-mcp needs the mcp package: install storeprint with its [mcp] extra.')
    server.run()


if __name__ == '__main__':
    main()
