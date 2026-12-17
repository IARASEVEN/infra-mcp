import asyncio
import json
import stat
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError, UnexpectedToolError

from infra_mcp.audit import AuditLogger, redact_args, summarize_result
from infra_mcp.errors import ErrorCode, InfraMCPError

FIXED_TS = datetime(2026, 1, 1, tzinfo=UTC)


@pytest.fixture
def audit(tmp_path: Path):
    logger = AuditLogger(tmp_path / "logs" / "audit.log", clock=lambda: FIXED_TS)
    yield logger
    logger.close()


def records(audit: AuditLogger) -> list[dict[str, Any]]:
    return [json.loads(line) for line in audit._path.read_text().splitlines()]


def test_successful_call_is_recorded(audit: AuditLogger) -> None:
    @audit.audited
    def k8s_status(namespace: str, limit: int = 10) -> dict[str, Any]:
        return {"pods": [1, 2]}

    assert k8s_status("demo") == {"pods": [1, 2]}
    [rec] = records(audit)
    assert rec["ts"] == FIXED_TS.isoformat()
    assert rec["tool"] == "k8s_status"
    assert rec["args"] == {"namespace": "demo", "limit": 10}  # defaults are recorded
    assert rec["status"] == "ok"
    assert rec["result"]["keys"] == ["pods"]
    assert "duration_ms" in rec


def test_guardrail_denial_is_recorded_as_denied(audit: AuditLogger) -> None:
    @audit.audited
    def k8s_status(namespace: str) -> None:
        raise InfraMCPError(ErrorCode.NAMESPACE_NOT_ALLOWED, "no")

    with pytest.raises(InfraMCPError):
        k8s_status(namespace="kube-system")
    [rec] = records(audit)
    assert rec["status"] == "denied"
    assert rec["error"]["code"] == "NAMESPACE_NOT_ALLOWED"


def test_backend_error_is_recorded_as_error(audit: AuditLogger) -> None:
    @audit.audited
    def k8s_logs(pod: str) -> None:
        raise InfraMCPError(ErrorCode.NOT_FOUND, "missing")

    with pytest.raises(InfraMCPError):
        k8s_logs("web")
    assert records(audit)[0]["status"] == "error"


def test_unexpected_crash_records_type_but_not_message(audit: AuditLogger) -> None:
    @audit.audited
    def k8s_logs(pod: str) -> None:
        raise RuntimeError("connection to 10.0.0.12 failed with token abc")

    with pytest.raises(RuntimeError):
        k8s_logs("web")
    [rec] = records(audit)
    assert rec["error"] == {"code": "INTERNAL_ERROR", "type": "RuntimeError"}
    assert "10.0.0.12" not in json.dumps(rec)


def test_async_tools_are_supported(audit: AuditLogger) -> None:
    @audit.audited
    async def k8s_status(namespace: str) -> list[int]:
        return [1, 2, 3]

    assert asyncio.run(k8s_status("demo")) == [1, 2, 3]
    assert records(audit)[0]["result"]["items"] == 3


def test_sensitive_args_are_redacted() -> None:
    assert redact_args({"namespace": "demo", "api_token": "abc", "password": "x"}) == {
        "namespace": "demo",
        "api_token": "***",
        "password": "***",
    }


def test_long_args_are_truncated() -> None:
    value = redact_args({"manifest": "x" * 5000})["manifest"]
    assert value.endswith("<truncated 5000 chars>")
    assert len(value) < 1100


def test_result_content_is_not_stored() -> None:
    summary = summarize_result({"logs": "password=hunter2"})
    assert "hunter2" not in json.dumps(summary)
    assert summary["bytes"] > 0


def test_log_file_is_owner_only(audit: AuditLogger) -> None:
    assert stat.S_IMODE(audit._path.stat().st_mode) == 0o600


def test_decorated_tool_keeps_schema_and_works_through_mcp(audit: AuditLogger) -> None:
    """End-to-end through the real SDK: schema intact, errors reach the agent as JSON."""
    server = MCPServer(name="test")

    @server.tool()
    @audit.audited
    def k8s_status(namespace: str, limit: int = 10) -> dict[str, Any]:
        """Status of a namespace."""
        if namespace != "demo":
            raise InfraMCPError(ErrorCode.NAMESPACE_NOT_ALLOWED, "no", hint="use demo")
        return {"ok": True}

    async def scenario() -> None:
        [tool] = await server.list_tools()
        assert set(tool.input_schema["properties"]) == {"namespace", "limit"}
        assert tool.input_schema["required"] == ["namespace"]

        result = await server.call_tool("k8s_status", {"namespace": "demo"})
        assert not result.is_error

        # The SDK re-wraps it as a deliberate ToolError (not a crash) whose text is
        # what the agent reads: "Error executing tool k8s_status: {json}".
        with pytest.raises(ToolError) as info:
            await server.call_tool("k8s_status", {"namespace": "kube-system"})
        assert not isinstance(info.value, UnexpectedToolError)
        payload = json.loads(str(info.value).split(": ", 1)[1])
        assert payload["error"]["hint"] == "use demo"

    asyncio.run(scenario())
    assert [r["status"] for r in records(audit)] == ["ok", "denied"]
