"""Kubernetes tools (read-only).

`K8sTools` holds the logic and returns plain dicts. `register_k8s_tools` exposes
it over MCP: that layer only adds the parameter descriptions the agent sees,
the read-only annotations and auditing.

Every method follows the same order: guardrails -> backend -> shape the output.
Nothing reaches the API before the guardrails pass.
"""

import copy
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Annotated, Any

from mcp.server.mcpserver import MCPServer
from mcp.types import ToolAnnotations
from pydantic import Field

from infra_mcp.audit import AuditLogger
from infra_mcp.errors import ErrorCode, InfraMCPError
from infra_mcp.guardrails import Guardrails
from infra_mcp.redaction import MASK, SENSITIVE_KEY_RE, redact_text
from infra_mcp.tools.k8s_client import K8sReader
from infra_mcp.tools.k8s_diagnose_rules import diagnose_pod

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


MAX_EVENTS = 20
# Diagnose attaches a few log lines to crash findings; bounded to keep it fast.
DIAGNOSE_LOG_LINES = 20
DIAGNOSE_MAX_LOG_FETCHES = 5
# The kubelet answers 200 OK with this text when a container instance's logs are
# gone (e.g. previous=true but the crashed instance is still the current one).
_KUBELET_NO_LOGS = "unable to retrieve container logs for "
_DROPPED_ANNOTATIONS = frozenset(
    {
        # Holds the full applied manifest, including any literal env values.
        "kubectl.kubernetes.io/last-applied-configuration",
    }
)
_CONTAINER_LISTS = ("initContainers", "containers", "ephemeralContainers")


def _pod_spec_of(obj: dict[str, Any]) -> dict[str, Any] | None:
    """The PodSpec inside a Pod or a workload (Deployment, Job, ...), if any."""
    spec = obj.get("spec") or {}
    if "containers" in spec:
        return spec
    return (spec.get("template") or {}).get("spec")


def sanitize_object(obj: dict[str, Any]) -> tuple[dict[str, Any], int]:
    """Strip noise and secrets from an API object. Returns (object, redaction count).

    - managedFields and last-applied-configuration are dropped (noise / a full
      copy of the manifest).
    - Annotation values with sensitive-looking keys are masked.
    - Literal env values are masked *by position*, whatever they look like:
      putting credentials in `env[].value` is a common anti-pattern and a regex
      would miss many of them. References (valueFrom/envFrom) are kept, since
      they show *where* config comes from without revealing it.
    - command/args go through text redaction (catches --password=...).
    """
    obj = copy.deepcopy(obj)
    redactions = 0

    meta = obj.get("metadata") or {}
    meta.pop("managedFields", None)
    annotations = meta.get("annotations") or {}
    for key in list(annotations):
        if key in _DROPPED_ANNOTATIONS:
            del annotations[key]
        elif SENSITIVE_KEY_RE.search(key):
            annotations[key] = MASK
            redactions += 1

    pod_spec = _pod_spec_of(obj)
    if pod_spec:
        for list_name in _CONTAINER_LISTS:
            for container in pod_spec.get(list_name) or []:
                for env in container.get("env") or []:
                    if "value" in env:
                        env["value"] = MASK
                        redactions += 1
                for field in ("command", "args"):
                    if container.get(field):
                        masked = [redact_text(arg) for arg in container[field]]
                        container[field] = [text for text, _ in masked]
                        redactions += sum(count for _, count in masked)

    return {k: obj[k] for k in ("kind", "metadata", "spec", "status") if k in obj}, redactions


def summarize_events(events: list[dict[str, Any]], now: datetime) -> list[dict[str, Any]]:
    """Most recent events last, kubectl-describe style, capped at MAX_EVENTS."""

    def last_seen(e: dict[str, Any]) -> str:
        return e.get("lastTimestamp") or e.get("eventTime") or e.get("firstTimestamp") or ""

    recent = sorted(events, key=last_seen)[-MAX_EVENTS:]
    return [
        {
            "type": e.get("type"),
            "reason": e.get("reason"),
            "message": redact_text(e.get("message") or "")[0],
            "count": e.get("count") or 1,
            "last_seen": format_age(last_seen(e) or None, now),
        }
        for e in recent
    ]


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
        if raw.startswith(_KUBELET_NO_LOGS):
            raise InfraMCPError(
                ErrorCode.NOT_FOUND,
                f"Logs of the {'previous' if previous else 'current'} container instance "
                "are not available.",
                hint=f"Retry with previous={str(not previous).lower()}. While a crash-looping "
                "container is still 'terminated' (status Error), the crashed instance is the "
                "current one.",
            )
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

    def describe(self, namespace: str, kind: str, name: str) -> dict[str, Any]:
        self._guard.require_namespace(namespace)
        canonical_kind = self._guard.require_kind(kind)
        self._guard.require_valid_name(name)

        obj = self._reader.read(canonical_kind, namespace, name)
        sanitized, redactions = sanitize_object(obj)
        events = self._reader.list_events(namespace, canonical_kind, name)
        return {
            "kind": canonical_kind,
            "namespace": namespace,
            "name": name,
            "redactions": redactions,
            "object": sanitized,
            "events": summarize_events(events, self._clock()),
        }

    def diagnose(self, namespace: str, pod: str | None = None) -> dict[str, Any]:
        self._guard.require_namespace(namespace)
        if pod is not None:
            self._guard.require_valid_name(pod, "pod name")
            pods = [self._reader.read("pod", namespace, pod)]
        else:
            pods = self._reader.list_pods(namespace)

        events_by_pod: dict[str, list[dict[str, Any]]] = {}
        for ev in self._reader.list_events(namespace, "pod", pod):
            events_by_pod.setdefault(ev["involvedObject"]["name"], []).append(ev)

        findings = []
        for p in pods:
            name = p["metadata"]["name"]
            findings.extend(f.to_dict() for f in diagnose_pod(p, events_by_pod.get(name, [])))

        self._attach_crash_logs(namespace, findings)
        findings, truncated = self._guard.cap_items(findings)
        affected = {f["pod"] for f in findings}
        healthy = [p["metadata"]["name"] for p in pods if p["metadata"]["name"] not in affected]
        return {
            "namespace": namespace,
            "pods_checked": len(pods),
            "pods_with_findings": len(affected),
            "healthy_pods": self._guard.cap_items(healthy)[0],
            "findings": findings,
            "truncated": truncated,
            **({} if findings else {"message": "No known failure patterns detected."}),
        }

    def _attach_crash_logs(self, namespace: str, findings: list[dict[str, Any]]) -> None:
        """Add the crashed instance's last log lines to crash findings (best effort).

        If the container is still `terminated`, the crashed instance is the current
        one; once it's `waiting` to restart, the crash is in the previous instance.
        """
        crashes = [f for f in findings if f["problem"] in ("CrashLoopBackOff", "OOMKilled")]
        for finding in crashes[:DIAGNOSE_MAX_LOG_FETCHES]:
            previous = finding["evidence"].get("container_state") != "terminated"
            try:
                text = self.logs(
                    namespace,
                    finding["pod"],
                    finding.get("container"),
                    DIAGNOSE_LOG_LINES,
                    previous,
                )["logs"]
            except InfraMCPError:
                continue  # logs may already be gone; the finding stands on its own
            finding["evidence"]["crash_logs"] = text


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
                description="Logs of the previous container instance. Use it for a crash loop "
                "whose container is waiting to restart (CrashLoopBackOff); if the container is "
                "still terminated (status Error), the crash is in the current instance."
            ),
        ] = False,
    ) -> dict[str, Any]:
        """Tail of a pod container's logs. Values that look like secrets (tokens, passwords,
        keys, credentials in URLs) are masked; 'redactions' counts how many."""
        return k8s.logs(namespace, pod, container, tail_lines, previous)

    @server.tool(annotations=_READ_ONLY)
    @audit.audited
    def k8s_describe(
        namespace: Namespace,
        kind: Annotated[
            str,
            Field(
                description="One of: pod, deployment, replicaset, statefulset, daemonset, "
                "service, job (common aliases like 'deploy' or 'svc' work). "
                "Secrets and ConfigMaps are never exposed."
            ),
        ],
        name: Annotated[str, Field(description="Object name.")],
    ) -> dict[str, Any]:
        """Full spec and status of one object plus its recent events, like
        `kubectl describe`. Literal env var values and secret-looking values are masked."""
        return k8s.describe(namespace, kind, name)

    @server.tool(annotations=_READ_ONLY)
    @audit.audited
    def k8s_diagnose(
        namespace: Namespace,
        pod: Annotated[
            str | None, Field(description="Limit to one pod; omit to scan the whole namespace.")
        ] = None,
    ) -> dict[str, Any]:
        """Detect common pod failures and explain the probable cause: CrashLoopBackOff
        (with exit-code interpretation and the crashed instance's logs), OOMKilled,
        ImagePullBackOff/ErrImagePull, CreateContainerConfigError and unschedulable
        Pending pods. Each finding includes the evidence it is based on and next steps."""
        return k8s.diagnose(namespace, pod)
