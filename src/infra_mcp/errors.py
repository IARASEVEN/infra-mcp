"""Structured errors returned to the agent.

Every anticipated failure is an `InfraMCPError` carrying a stable machine-readable
`code`, a human `message` and an optional `hint` telling the agent how to
recover (e.g. which namespaces *are* allowed).

`InfraMCPError` subclasses the SDK's `ToolError`, so the MCP server returns it as
a `CallToolResult(is_error=True)` whose text is the JSON payload. Any *other*
exception is treated by the SDK as a crash: the client only sees a generic
"Error executing tool <name>" and the traceback stays in the server logs, so
unexpected failures can't leak internals.
"""

import json
from enum import StrEnum
from typing import Any

from kubernetes.client.exceptions import ApiException
from mcp.server.mcpserver.exceptions import ToolError
from urllib3.exceptions import HTTPError as Urllib3HTTPError

_MAX_BACKEND_MESSAGE = 300


class ErrorCode(StrEnum):
    # Guardrail denials: the request was understood but is not permitted.
    NAMESPACE_NOT_ALLOWED = "NAMESPACE_NOT_ALLOWED"
    KIND_NOT_ALLOWED = "KIND_NOT_ALLOWED"
    # Bad input from the caller.
    INVALID_ARGUMENT = "INVALID_ARGUMENT"
    # Backend (Kubernetes API) outcomes.
    NOT_FOUND = "NOT_FOUND"
    FORBIDDEN = "FORBIDDEN"
    UNAUTHORIZED = "UNAUTHORIZED"
    BACKEND_UNAVAILABLE = "BACKEND_UNAVAILABLE"
    BACKEND_ERROR = "BACKEND_ERROR"


# Codes that mean "a guardrail said no", as opposed to "something failed".
# The audit log records these with status "denied".
DENIAL_CODES = frozenset({ErrorCode.NAMESPACE_NOT_ALLOWED, ErrorCode.KIND_NOT_ALLOWED})


class InfraMCPError(ToolError):
    def __init__(self, code: ErrorCode, message: str, hint: str | None = None) -> None:
        self.code = code
        self.message = message
        self.hint = hint
        super().__init__(self.to_json())

    @property
    def is_denial(self) -> bool:
        return self.code in DENIAL_CODES

    def to_dict(self) -> dict[str, Any]:
        error: dict[str, Any] = {"code": self.code.value, "message": self.message}
        if self.hint:
            error["hint"] = self.hint
        return {"error": error}

    def to_json(self) -> str:
        return json.dumps(self.to_dict())


def _k8s_status_message(exc: ApiException) -> str:
    """Extract the human message from a Kubernetes `Status` body, truncated.

    We deliberately don't forward the raw body or headers: only the `message`
    field, which is the API server's own user-facing explanation.
    """
    try:
        message = json.loads(exc.body or "")["message"]
    except (ValueError, KeyError, TypeError):
        message = exc.reason or "unknown error"
    return str(message)[:_MAX_BACKEND_MESSAGE]


def from_k8s_exception(exc: Exception) -> InfraMCPError:
    """Translate a Kubernetes client exception into a structured error."""
    if isinstance(exc, ApiException):
        message = _k8s_status_message(exc)
        match exc.status:
            case 404:
                return InfraMCPError(
                    ErrorCode.NOT_FOUND,
                    message,
                    "Check the name; use k8s_status to list what exists in the namespace.",
                )
            case 401:
                return InfraMCPError(
                    ErrorCode.UNAUTHORIZED,
                    message,
                    "The kube credentials were rejected; the operator must refresh them.",
                )
            case 403:
                return InfraMCPError(
                    ErrorCode.FORBIDDEN,
                    message,
                    "The server's Kubernetes identity lacks RBAC permission for this.",
                )
            case status if status is not None and status >= 500:
                return InfraMCPError(ErrorCode.BACKEND_UNAVAILABLE, message, "Retry later.")
            case _:
                return InfraMCPError(ErrorCode.BACKEND_ERROR, message)
    if isinstance(exc, Urllib3HTTPError):
        # Connection refused, DNS failure, timeout... The exception text can contain
        # internal hostnames, so it's not forwarded.
        return InfraMCPError(
            ErrorCode.BACKEND_UNAVAILABLE,
            "Could not reach the Kubernetes API server.",
            "Check that the cluster is running and the configured context is reachable.",
        )
    return InfraMCPError(ErrorCode.BACKEND_ERROR, "Unexpected Kubernetes client error.")
