"""Audit log: one JSON line per tool call.

Each record answers "who asked for what, when, and what happened":

    {"ts": "...", "tool": "k8s_logs", "args": {...}, "status": "ok",
     "duration_ms": 41.2, "result": {"type": "dict", "bytes": 5120, "keys": [...]}}

Design choices:
- **Summary, not payload.** We record the result's shape and size, never its
  content. Pod logs can be megabytes and may contain sensitive data; the audit
  log must not become a second copy of everything the agent saw.
- **Args are redacted** by key name and long values are truncated.
- **Three outcomes:** `ok`, `denied` (a guardrail refused) and `error`.
  Separating denials makes "what did the agent *try* to do" easy to query.
- **Fail fast:** the file is opened at startup, so an unwritable path stops the
  server instead of silently running without an audit trail.
- **Thread-safe:** sync tools run on worker threads, so writes take a lock.
"""

import contextlib
import functools
import inspect
import json
import os
import re
import threading
import time
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, ParamSpec, TypeVar

from infra_mcp.errors import InfraMCPError

P = ParamSpec("P")
R = TypeVar("R")

_SENSITIVE_KEY_RE = re.compile(r"pass|secret|token|key|credential|auth", re.IGNORECASE)
_MAX_ARG_CHARS = 1000
REDACTED = "***"


def redact_args(args: dict[str, Any]) -> dict[str, Any]:
    """Mask values whose key looks sensitive; truncate long strings."""
    redacted: dict[str, Any] = {}
    for key, value in args.items():
        if _SENSITIVE_KEY_RE.search(key):
            redacted[key] = REDACTED
        elif isinstance(value, str) and len(value) > _MAX_ARG_CHARS:
            redacted[key] = f"{value[:_MAX_ARG_CHARS]}...<truncated {len(value)} chars>"
        else:
            redacted[key] = value
    return redacted


def summarize_result(result: Any) -> dict[str, Any]:
    """Describe a result's shape and size without storing its content."""
    summary: dict[str, Any] = {"type": type(result).__name__}
    with contextlib.suppress(TypeError, ValueError):
        summary["bytes"] = len(json.dumps(result, default=str))
    if isinstance(result, dict):
        summary["keys"] = sorted(map(str, result))[:20]
    elif isinstance(result, list | tuple):
        summary["items"] = len(result)
    return summary


class AuditLogger:
    def __init__(self, path: Path, clock: Callable[[], datetime] | None = None) -> None:
        self._path = path
        self._clock = clock or (lambda: datetime.now(UTC))
        self._lock = threading.Lock()
        path.parent.mkdir(parents=True, exist_ok=True)
        # O_APPEND makes each write land at the end even with other writers;
        # 0o600 because the trail shows what was accessed and by which tool.
        self._fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)

    def write(self, record: dict[str, Any]) -> None:
        line = json.dumps(record, default=str, separators=(",", ":")) + "\n"
        with self._lock:
            os.write(self._fd, line.encode())

    def close(self) -> None:
        os.close(self._fd)

    def record(
        self,
        tool: str,
        args: dict[str, Any],
        started: float,
        *,
        result: Any = None,
        error: BaseException | None = None,
    ) -> None:
        entry: dict[str, Any] = {
            "ts": self._clock().isoformat(),
            "tool": tool,
            "args": redact_args(args),
            "duration_ms": round((time.perf_counter() - started) * 1000, 1),
        }
        if error is None:
            entry["status"] = "ok"
            entry["result"] = summarize_result(result)
        elif isinstance(error, InfraMCPError):
            entry["status"] = "denied" if error.is_denial else "error"
            entry["error"] = error.to_dict()["error"]
        else:
            # Unexpected crash: record the type only; the message may hold internals
            # and the full traceback is already logged to stderr by the SDK.
            entry["status"] = "error"
            entry["error"] = {"code": "INTERNAL_ERROR", "type": type(error).__name__}
        self.write(entry)

    def audited(self, func: Callable[P, R]) -> Callable[P, R]:
        """Decorator that records every call of a tool function.

        `functools.wraps` keeps the original signature visible to
        `inspect.signature`, which the MCP SDK uses to build the tool's input schema.
        """
        signature = inspect.signature(func)
        tool = func.__name__

        def bound_args(*args: P.args, **kwargs: P.kwargs) -> dict[str, Any]:
            try:
                bound = signature.bind(*args, **kwargs)
            except TypeError:
                return {"_unbindable": True}
            bound.apply_defaults()
            return dict(bound.arguments)

        if inspect.iscoroutinefunction(func):

            @functools.wraps(func)
            async def async_wrapper(*args: P.args, **kwargs: P.kwargs) -> Any:
                started = time.perf_counter()
                call_args = bound_args(*args, **kwargs)
                try:
                    result = await func(*args, **kwargs)  # type: ignore[misc]
                except BaseException as exc:
                    self.record(tool, call_args, started, error=exc)
                    raise
                self.record(tool, call_args, started, result=result)
                return result

            return async_wrapper  # type: ignore[return-value]

        @functools.wraps(func)
        def wrapper(*args: P.args, **kwargs: P.kwargs) -> R:
            started = time.perf_counter()
            call_args = bound_args(*args, **kwargs)
            try:
                result = func(*args, **kwargs)
            except BaseException as exc:
                self.record(tool, call_args, started, error=exc)
                raise
            self.record(tool, call_args, started, result=result)
            return result

        return wrapper
