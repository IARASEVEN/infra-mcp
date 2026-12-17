import json

import pytest
from kubernetes.client.exceptions import ApiException
from mcp.server.mcpserver.exceptions import ToolError
from urllib3.exceptions import MaxRetryError

from infra_mcp.errors import ErrorCode, InfraMCPError, from_k8s_exception


def api_exception(status: int, message: str | None = None) -> ApiException:
    body = json.dumps({"kind": "Status", "message": message}) if message else None
    return ApiException(status=status, reason="Reason", body=body)


def test_error_serializes_to_structured_json() -> None:
    err = InfraMCPError(ErrorCode.NAMESPACE_NOT_ALLOWED, "nope", hint="use demo")
    assert json.loads(str(err)) == {
        "error": {"code": "NAMESPACE_NOT_ALLOWED", "message": "nope", "hint": "use demo"}
    }


def test_hint_is_omitted_when_absent() -> None:
    assert "hint" not in InfraMCPError(ErrorCode.NOT_FOUND, "x").to_dict()["error"]


def test_is_a_sdk_tool_error_so_the_message_reaches_the_agent() -> None:
    assert isinstance(InfraMCPError(ErrorCode.NOT_FOUND, "x"), ToolError)


def test_denials_are_distinguished_from_failures() -> None:
    assert InfraMCPError(ErrorCode.NAMESPACE_NOT_ALLOWED, "x").is_denial
    assert not InfraMCPError(ErrorCode.NOT_FOUND, "x").is_denial


@pytest.mark.parametrize(
    ("status", "code"),
    [
        (404, ErrorCode.NOT_FOUND),
        (401, ErrorCode.UNAUTHORIZED),
        (403, ErrorCode.FORBIDDEN),
        (500, ErrorCode.BACKEND_UNAVAILABLE),
        (503, ErrorCode.BACKEND_UNAVAILABLE),
        (409, ErrorCode.BACKEND_ERROR),
    ],
)
def test_api_exception_status_mapping(status: int, code: ErrorCode) -> None:
    assert from_k8s_exception(api_exception(status, "msg")).code == code


def test_uses_kubernetes_status_message() -> None:
    err = from_k8s_exception(api_exception(404, 'pods "web" not found'))
    assert err.message == 'pods "web" not found'


def test_falls_back_to_reason_when_body_is_not_json() -> None:
    err = from_k8s_exception(ApiException(status=404, reason="Not Found", body="<html>"))
    assert err.message == "Not Found"


def test_backend_message_is_truncated() -> None:
    err = from_k8s_exception(api_exception(400, "x" * 10_000))
    assert len(err.message) == 300


def test_connection_errors_do_not_leak_hostnames() -> None:
    exc = MaxRetryError(pool=None, url="https://internal-api.corp.example:6443/api")  # type: ignore[arg-type]
    err = from_k8s_exception(exc)
    assert err.code == ErrorCode.BACKEND_UNAVAILABLE
    assert "internal-api" not in str(err)
