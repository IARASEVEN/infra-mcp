import asyncio
from pathlib import Path

from tests.fakes import FakeK8sReader, pod

from infra_mcp.audit import AuditLogger
from infra_mcp.config import Config
from infra_mcp.server import build_server


def test_registers_read_only_k8s_tools(config: Config, tmp_path: Path) -> None:
    server = build_server(config, k8s_reader=FakeK8sReader(), audit=AuditLogger(tmp_path / "a.log"))
    tools = asyncio.run(server.list_tools())
    assert server.name == "infra-mcp"
    assert {t.name for t in tools} == {"k8s_status", "k8s_logs", "k8s_describe", "k8s_diagnose"}
    assert all(t.annotations and t.annotations.read_only_hint for t in tools)


def test_blank_optional_arguments_over_mcp(config: Config, tmp_path: Path) -> None:
    """Regression: clients like the MCP Inspector send "" for optional fields left empty."""
    reader = FakeK8sReader(pods=[pod("web-1")], logs={("web-1", False): "hello"})
    server = build_server(config, k8s_reader=reader, audit=AuditLogger(tmp_path / "a.log"))

    async def scenario() -> None:
        result = await server.call_tool("k8s_diagnose", {"namespace": "demo", "pod": ""})
        assert not result.is_error
        assert result.structured_content["pods_checked"] == 1
        result = await server.call_tool(
            "k8s_logs", {"namespace": "demo", "pod": "web-1", "container": " "}
        )
        assert not result.is_error
        assert result.structured_content["logs"] == "hello"

    asyncio.run(scenario())
