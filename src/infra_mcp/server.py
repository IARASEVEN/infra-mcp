"""MCP server entrypoint.

This module only wires things together: config -> guardrails, audit, backend
adapters -> tools. All behaviour lives in `infra_mcp.tools.*` so it can be
unit-tested without MCP.

Note on stdio transport: stdout is the MCP protocol channel. Nothing in this
process may print to stdout; logs go to stderr and the audit log goes to a file.
"""

import logging
import sys

from mcp.server.mcpserver import MCPServer

from infra_mcp import __version__
from infra_mcp.audit import AuditLogger
from infra_mcp.config import Config, ConfigError, load_config
from infra_mcp.guardrails import Guardrails
from infra_mcp.tools.k8s import K8sTools, register_k8s_tools
from infra_mcp.tools.k8s_client import K8sReader, KubernetesReader

logger = logging.getLogger("infra_mcp")

INSTRUCTIONS = (
    "Tools to inspect infrastructure. Read-only. Only allowlisted Kubernetes "
    "namespaces are accessible; errors are JSON with a 'code' and often a 'hint' "
    "explaining how to recover."
)


def build_server(
    config: Config,
    k8s_reader: K8sReader | None = None,
    audit: AuditLogger | None = None,
) -> MCPServer:
    """Assemble the server. Dependencies are injectable so tests can use fakes."""
    server = MCPServer(name="infra-mcp", version=__version__, instructions=INSTRUCTIONS)
    audit = audit or AuditLogger(config.audit.log_path)
    guard = Guardrails(config)
    reader = k8s_reader or KubernetesReader(config.kubernetes)
    register_k8s_tools(server, K8sTools(reader, guard), audit)
    return server


def main() -> None:
    logging.basicConfig(
        stream=sys.stderr,
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    try:
        config = load_config()
        server = build_server(config)
    except (ConfigError, OSError) as exc:
        logger.error("infra-mcp failed to start: %s", exc)
        sys.exit(2)
    logger.info(
        "infra-mcp %s started (context=%s, namespaces=%s)",
        __version__,
        config.kubernetes.context,
        ",".join(config.kubernetes.allowed_namespaces),
    )
    server.run(transport="stdio")


if __name__ == "__main__":
    main()
