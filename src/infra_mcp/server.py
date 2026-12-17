"""MCP server entrypoint.

This module only wires things together: it builds the server and registers tools.
All behaviour lives in `infra_mcp.tools.*` so it can be unit-tested without MCP.

Note on stdio transport: stdout is the MCP protocol channel. Nothing in this
process may print to stdout; logs go to stderr and the audit log goes to a file.
"""

import logging
import sys

from mcp.server.mcpserver import MCPServer

from infra_mcp import __version__

INSTRUCTIONS = (
    "Tools to inspect and operate infrastructure. Read-only by default. "
    "Only allowlisted Kubernetes namespaces are accessible."
)


def build_server() -> MCPServer:
    """Create the MCP server and register tools. Kept separate from `main` for tests."""
    return MCPServer(name="infra-mcp", version=__version__, instructions=INSTRUCTIONS)


def main() -> None:
    logging.basicConfig(
        stream=sys.stderr,
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    build_server().run(transport="stdio")


if __name__ == "__main__":
    main()
