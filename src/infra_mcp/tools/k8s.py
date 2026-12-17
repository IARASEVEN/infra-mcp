"""Kubernetes tools (read-only).

`K8sTools` holds the logic and returns plain dicts. `register_k8s_tools` exposes
it over MCP: that layer only adds the parameter descriptions the agent sees,
the read-only annotations and auditing.

Every method follows the same order: guardrails -> backend -> shape the output.
Nothing reaches the API before the guardrails pass.
"""

from collections.abc import Callable
from datetime import UTC, datetime
from typing import Annotated, Any

from mcp.server.mcpserver import MCPServer
from mcp.types import ToolAnnotations
from pydantic import Field

from infra_mcp.audit import AuditLogger
from infra_mcp.guardrails import Guardrails
from infra_mcp.redaction import redact_text
from infra_mcp.tools.k8s_client import K8sReader

Clock = Callable[[], datetime]


def _parse_ts(value: str | None) -> datetime | None:
    if not value:
        return None
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def format_age(timestamp: str | None, now: datetime) -> str | None:
    """Human age like kubectl: 45s, 12m, 3h, 5d."""
    started = _parse_ts(timestamp)
    if started is None:
        return None
    seconds = max(0, int((now - started).total_seconds()))
    for unit, size in (("d", 86400), ("h", 3600), ("m", 60)):
        if seconds >= size:
            return f"{seconds // size}{unit}"
    return f"{seconds}s"


def pod_problem_reason(pod: dict[str, Any]) -> str | None:
    """The most specific 'why is this pod unhappy' reason, kubectl-style."""
    status = pod.get("status", {})
    statuses = status.get("initContainerStatuses", []) + status.get("containerStatuses", [])
    for cs in statuses:
        state = cs.get("state", {})
        if waiting := state.get("waiting"):
            return waiting.get("reason")
        terminated = state.get("terminated")
        if terminated and terminated.get("exitCode", 0) != 0:
            return terminated.get("reason") or "Error"
    if status.get("reason"):  # e.g. Evicted
        return status["reason"]
    if status.get("phase") == "Pending":
        for cond in status.get("conditions", []):
            if cond.get("type") == "PodScheduled" and cond.get("status") == "False":
                return cond.get("reason") or "Pending"
    return None


def _pod_summary(pod: dict[str, Any], now: datetime) -> dict[str, Any]:
    meta, spec, status = pod.get("metadata", {}), pod.get("spec", {}), pod.get("status", {})
    statuses = status.get("containerStatuses", [])
    containers = spec.get("containers", [])
    return {
        "name": meta.get("name"),
        "phase": status.get("phase"),
        "ready": f"{sum(1 for c in statuses if c.get('ready'))}/{len(containers)}",
        "restarts": sum(c.get("restartCount", 0) for c in statuses),
        "reason": pod_problem_reason(pod),
        "age": format_age(meta.get("creationTimestamp"), now),
        "node": spec.get("nodeName"),
    }


def _deployment_summary(dep: dict[str, Any], now: datetime) -> dict[str, Any]:
    meta, spec, status = dep.get("metadata", {}), dep.get("spec", {}), dep.get("status", {})
    desired = spec.get("replicas", 0)
    ready = status.get("readyReplicas", 0)
    return {
        "name": meta.get("name"),
        "ready": f"{ready}/{desired}",
        "up_to_date": status.get("updatedReplicas", 0),
        "available": status.get("availableReplicas", 0),
        "healthy": ready == desired,
        "age": format_age(meta.get("creationTimestamp"), now),
    }


class K8sTools:
    def __init__(self, reader: K8sReader, guard: Guardrails, clock: Clock | None = None) -> None:
        self._reader = reader
        self._guard = guard
        self._clock = clock or (lambda: datetime.now(UTC))

    def status(self, namespace: str) -> dict[str, Any]:
        self._guard.require_namespace(namespace)
        now = self._clock()
        deployments, deps_truncated = self._guard.cap_items(
            [_deployment_summary(d, now) for d in self._reader.list_deployments(namespace)]
        )
        pods, pods_truncated = self._guard.cap_items(
            [_pod_summary(p, now) for p in self._reader.list_pods(namespace)]
        )
        return {
            "namespace": namespace,
            "summary": {
                "deployments": len(deployments),
                "deployments_unhealthy": sum(1 for d in deployments if not d["healthy"]),
                "pods": len(pods),
                "pods_with_problems": sum(1 for p in pods if p["reason"]),
            },
            "deployments": deployments,
            "pods": pods,
            "truncated": deps_truncated or pods_truncated,
        }

    def logs(
        self,
        namespace: str,
        pod: str,
        container: str | None = None,
        tail_lines: int = 100,
        previous: bool = False,
    ) -> dict[str, Any]:
        self._guard.require_namespace(namespace)
        self._guard.require_valid_name(pod, "pod name")
        if container is not None:
            self._guard.require_valid_name(container, "container name")
        lines = self._guard.clamp_log_lines(tail_lines)

        raw = self._reader.read_pod_log(namespace, pod, container, lines, previous)
        text, redactions = redact_text(raw)
        return {
            "namespace": namespace,
            "pod": pod,
            "container": container,
            "previous": previous,
            "tail_lines": lines,
            "redactions": redactions,
            "logs": text,
        }


_READ_ONLY = ToolAnnotations(read_only_hint=True, destructive_hint=False, open_world_hint=False)

Namespace = Annotated[str, Field(description="Kubernetes namespace (must be allowlisted).")]


def register_k8s_tools(server: MCPServer, k8s: K8sTools, audit: AuditLogger) -> None:
    @server.tool(annotations=_READ_ONLY)
    @audit.audited
    def k8s_status(namespace: Namespace) -> dict[str, Any]:
        """Overview of a namespace: deployments (ready/desired) and pods (phase,
        readiness, restarts and the reason a pod is unhealthy, if any).
        Start here, then use k8s_diagnose on anything with a reason."""
        return k8s.status(namespace)

    @server.tool(annotations=_READ_ONLY)
    @audit.audited
    def k8s_logs(
        namespace: Namespace,
        pod: Annotated[str, Field(description="Pod name, e.g. from k8s_status.")],
        container: Annotated[
            str | None, Field(description="Container name; required if the pod has several.")
        ] = None,
        tail_lines: Annotated[
            int, Field(description="Lines from the end of the log (capped by server config).")
        ] = 100,
        previous: Annotated[
            bool,
            Field(
                description="Logs of the previous, terminated container instance. "
                "Use this for CrashLoopBackOff: the current instance has often logged nothing yet."
            ),
        ] = False,
    ) -> dict[str, Any]:
        """Tail of a pod container's logs. Values that look like secrets (tokens, passwords,
        keys, credentials in URLs) are masked; 'redactions' counts how many."""
        return k8s.logs(namespace, pod, container, tail_lines, previous)
