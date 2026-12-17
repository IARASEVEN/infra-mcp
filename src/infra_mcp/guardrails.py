"""Policy checks run *before* any call reaches a backend.

Guardrails are pure functions of the (immutable) config and the tool arguments:
no I/O, no client. That keeps them trivially unit-testable and makes the
security policy readable in one place.

Note there is no runtime "context" check: the kube context is not a tool
argument at all. The client is built once from `config.kubernetes.context`, so
the agent has no way to point the server at a different cluster.
"""

import re
from collections.abc import Sequence
from typing import TypeVar

from infra_mcp.config import Config
from infra_mcp.errors import ErrorCode, InfraMCPError

T = TypeVar("T")

# RFC 1123 subdomain: the rule Kubernetes applies to most object names.
_NAME_RE = re.compile(r"^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$")
_MAX_NAME_LEN = 253

# Kinds k8s_describe may read, keyed by every alias we accept -> canonical name.
# Secret and ConfigMap are intentionally absent: their whole purpose is to hold
# configuration and credentials, which must never be sent to an LLM.
_KIND_ALIASES: dict[str, str] = {
    alias: canonical
    for canonical, aliases in {
        "pod": ("pod", "pods", "po"),
        "deployment": ("deployment", "deployments", "deploy"),
        "replicaset": ("replicaset", "replicasets", "rs"),
        "statefulset": ("statefulset", "statefulsets", "sts"),
        "daemonset": ("daemonset", "daemonsets", "ds"),
        "service": ("service", "services", "svc"),
        "job": ("job", "jobs"),
    }.items()
    for alias in aliases
}
ALLOWED_KINDS: tuple[str, ...] = tuple(dict.fromkeys(_KIND_ALIASES.values()))
_SENSITIVE_KINDS = frozenset({"secret", "secrets", "configmap", "configmaps", "cm"})


class Guardrails:
    def __init__(self, config: Config) -> None:
        self._config = config

    def require_namespace(self, namespace: str) -> str:
        allowed = self._config.kubernetes.allowed_namespaces
        if namespace not in allowed:
            raise InfraMCPError(
                ErrorCode.NAMESPACE_NOT_ALLOWED,
                f"Namespace '{namespace}' is not in the allowlist.",
                hint=f"Allowed namespaces: {', '.join(allowed)}.",
            )
        return namespace

    @staticmethod
    def require_valid_name(name: str, what: str = "name") -> str:
        """Reject malformed object names early, with a clear error."""
        if not name or len(name) > _MAX_NAME_LEN or not _NAME_RE.match(name):
            raise InfraMCPError(
                ErrorCode.INVALID_ARGUMENT,
                f"Invalid {what}: '{name[:_MAX_NAME_LEN]}'.",
                hint="Kubernetes names are lowercase alphanumerics, '-' and '.'.",
            )
        return name

    @staticmethod
    def optional_name(value: str | None, what: str = "name") -> str | None:
        """Validate an optional name, treating '' and whitespace-only as omitted.

        Some clients (e.g. the MCP Inspector) send an empty string for an optional
        field the user left blank instead of leaving it out.
        """
        if value is None or not value.strip():
            return None
        return Guardrails.require_valid_name(value, what)

    @staticmethod
    def require_kind(kind: str) -> str:
        """Normalize a kind alias (e.g. 'deploy') and check it may be described."""
        normalized = kind.strip().lower()
        if normalized in _SENSITIVE_KINDS:
            raise InfraMCPError(
                ErrorCode.KIND_NOT_ALLOWED,
                f"Kind '{kind}' may contain credentials and is never exposed.",
                hint=f"Allowed kinds: {', '.join(ALLOWED_KINDS)}.",
            )
        if normalized not in _KIND_ALIASES:
            raise InfraMCPError(
                ErrorCode.KIND_NOT_ALLOWED,
                f"Kind '{kind}' is not supported.",
                hint=f"Allowed kinds: {', '.join(ALLOWED_KINDS)}.",
            )
        return _KIND_ALIASES[normalized]

    def clamp_log_lines(self, tail_lines: int) -> int:
        """Validate the requested log tail and cap it at the configured maximum."""
        if tail_lines <= 0:
            raise InfraMCPError(ErrorCode.INVALID_ARGUMENT, "tail_lines must be positive.")
        return min(tail_lines, self._config.limits.max_log_lines)

    def cap_items(self, items: Sequence[T]) -> tuple[list[T], bool]:
        """Return at most `max_items` items and whether the list was truncated."""
        limit = self._config.limits.max_items
        return list(items[:limit]), len(items) > limit
