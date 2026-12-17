"""In-memory stand-in for the Kubernetes API, implementing `K8sReader`."""

from typing import Any

from infra_mcp.errors import ErrorCode, InfraMCPError
from infra_mcp.tools.k8s_client import KIND_NAMES


class FakeK8sReader:
    def __init__(
        self,
        pods: list[dict[str, Any]] | None = None,
        deployments: list[dict[str, Any]] | None = None,
        objects: dict[tuple[str, str], dict[str, Any]] | None = None,
        events: list[dict[str, Any]] | None = None,
        logs: dict[tuple[str, bool], str] | None = None,
    ) -> None:
        self.pods = pods or []
        self.deployments = deployments or []
        self.objects = objects or {}  # (kind, name) -> object
        self.events = events or []
        self.logs = logs or {}  # (pod, previous) -> text
        self.calls: list[tuple[str, tuple[Any, ...]]] = []

    def list_pods(self, namespace: str) -> list[dict[str, Any]]:
        self.calls.append(("list_pods", (namespace,)))
        return self.pods

    def list_deployments(self, namespace: str) -> list[dict[str, Any]]:
        self.calls.append(("list_deployments", (namespace,)))
        return self.deployments

    def read(self, kind: str, namespace: str, name: str) -> dict[str, Any]:
        self.calls.append(("read", (kind, namespace, name)))
        if kind == "pod":
            for pod in self.pods:
                if pod["metadata"]["name"] == name:
                    return pod
        if (kind, name) in self.objects:
            return self.objects[(kind, name)]
        raise InfraMCPError(ErrorCode.NOT_FOUND, f'{kind} "{name}" not found')

    def list_events(
        self, namespace: str, kind: str | None = None, name: str | None = None
    ) -> list[dict[str, Any]]:
        self.calls.append(("list_events", (namespace, kind, name)))
        return [
            e
            for e in self.events
            if (kind is None or e["involvedObject"]["kind"] == KIND_NAMES[kind])
            and (name is None or e["involvedObject"]["name"] == name)
        ]

    def read_pod_log(
        self, namespace: str, pod: str, container: str | None, tail_lines: int, previous: bool
    ) -> str:
        self.calls.append(("read_pod_log", (namespace, pod, container, tail_lines, previous)))
        if (pod, previous) not in self.logs:
            raise InfraMCPError(ErrorCode.NOT_FOUND, f'pod "{pod}" logs not found')
        return "\n".join(self.logs[(pod, previous)].splitlines()[-tail_lines:])


def pod(
    name: str,
    *,
    phase: str = "Running",
    container_statuses: list[dict[str, Any]] | None = None,
    containers: list[dict[str, Any]] | None = None,
    conditions: list[dict[str, Any]] | None = None,
    created: str = "2026-01-01T00:00:00Z",
) -> dict[str, Any]:
    """Build a pod dict in the same shape the API (and our adapter) returns."""
    return {
        "kind": "Pod",
        "metadata": {"name": name, "namespace": "demo", "creationTimestamp": created},
        "spec": {"containers": containers or [{"name": "app", "image": "app:1"}]},
        "status": {
            "phase": phase,
            "containerStatuses": container_statuses
            if container_statuses is not None
            else [{"name": "app", "ready": True, "restartCount": 0, "state": {"running": {}}}],
            "conditions": conditions or [],
        },
    }


def event(kind: str, name: str, reason: str, message: str, type_: str = "Warning") -> dict:
    return {
        "involvedObject": {"kind": kind, "name": name},
        "type": type_,
        "reason": reason,
        "message": message,
        "count": 1,
        "lastTimestamp": "2026-01-01T00:05:00Z",
    }
