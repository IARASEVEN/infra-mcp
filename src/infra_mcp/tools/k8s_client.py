"""Thin read-only adapter over the official Kubernetes client.

The tools never touch `kubernetes.client` directly; they depend on the small
`K8sReader` protocol below. Two reasons:

1. **Testability.** Unit tests plug in an in-memory fake that returns plain
   dicts, so tool logic is tested without a cluster or heavy mocking.
2. **One place for backend concerns.** Serialization to plain dicts (the same
   camelCase shape as `kubectl get -o json`), request timeouts and translation
   of client exceptions into `InfraMCPError` all live here.

The protocol only has read methods: in phase 1 there is simply no code path
that could mutate the cluster.
"""

from collections.abc import Callable
from typing import Any, Protocol, TypeVar

from kubernetes import client as k8s
from kubernetes import config as k8s_config
from kubernetes.config.config_exception import ConfigException

from infra_mcp.config import ConfigError, KubernetesConfig
from infra_mcp.errors import InfraMCPError, from_k8s_exception

R = TypeVar("R")

REQUEST_TIMEOUT_SECONDS = 15
MAX_LOG_BYTES = 256 * 1024

# Canonical kind -> Kind as it appears in `involvedObject.kind` of events.
KIND_NAMES = {
    "pod": "Pod",
    "deployment": "Deployment",
    "replicaset": "ReplicaSet",
    "statefulset": "StatefulSet",
    "daemonset": "DaemonSet",
    "service": "Service",
    "job": "Job",
}


class K8sReader(Protocol):
    def list_pods(self, namespace: str) -> list[dict[str, Any]]: ...
    def list_deployments(self, namespace: str) -> list[dict[str, Any]]: ...
    def read(self, kind: str, namespace: str, name: str) -> dict[str, Any]: ...
    def list_events(
        self, namespace: str, kind: str | None = None, name: str | None = None
    ) -> list[dict[str, Any]]: ...
    def read_pod_log(
        self,
        namespace: str,
        pod: str,
        container: str | None,
        tail_lines: int,
        previous: bool,
    ) -> str: ...


class KubernetesReader:
    """`K8sReader` backed by a real cluster, pinned to the configured context."""

    def __init__(self, cfg: KubernetesConfig) -> None:
        try:
            # new_client_from_config builds an isolated ApiClient instead of
            # mutating the library's global default configuration.
            api_client = k8s_config.new_client_from_config(
                config_file=str(cfg.kubeconfig) if cfg.kubeconfig else None,
                context=cfg.context,
                persist_config=False,
            )
        except (ConfigException, FileNotFoundError) as exc:
            raise ConfigError(
                f"Cannot load kube context '{cfg.context}': {exc}. "
                "Check `kubectl config get-contexts`."
            ) from exc
        self._api = api_client
        self._core = k8s.CoreV1Api(api_client)
        self._apps = k8s.AppsV1Api(api_client)
        self._batch = k8s.BatchV1Api(api_client)
        self._readers: dict[str, Callable[..., Any]] = {
            "pod": self._core.read_namespaced_pod,
            "service": self._core.read_namespaced_service,
            "deployment": self._apps.read_namespaced_deployment,
            "replicaset": self._apps.read_namespaced_replica_set,
            "statefulset": self._apps.read_namespaced_stateful_set,
            "daemonset": self._apps.read_namespaced_daemon_set,
            "job": self._batch.read_namespaced_job,
        }

    def _call(self, fn: Callable[..., R], *args: Any, **kwargs: Any) -> R:
        try:
            return fn(*args, _request_timeout=REQUEST_TIMEOUT_SECONDS, **kwargs)
        except InfraMCPError:
            raise
        except Exception as exc:
            raise from_k8s_exception(exc) from exc

    def _to_dict(self, obj: Any) -> Any:
        return self._api.sanitize_for_serialization(obj)

    def list_pods(self, namespace: str) -> list[dict[str, Any]]:
        result = self._call(self._core.list_namespaced_pod, namespace)
        return self._to_dict(result.items)

    def list_deployments(self, namespace: str) -> list[dict[str, Any]]:
        result = self._call(self._apps.list_namespaced_deployment, namespace)
        return self._to_dict(result.items)

    def read(self, kind: str, namespace: str, name: str) -> dict[str, Any]:
        return self._to_dict(self._call(self._readers[kind], name, namespace))

    def list_events(
        self, namespace: str, kind: str | None = None, name: str | None = None
    ) -> list[dict[str, Any]]:
        selectors = []
        if kind:
            selectors.append(f"involvedObject.kind={KIND_NAMES[kind]}")
        if name:
            selectors.append(f"involvedObject.name={name}")
        result = self._call(
            self._core.list_namespaced_event, namespace, field_selector=",".join(selectors)
        )
        return self._to_dict(result.items)

    def read_pod_log(
        self,
        namespace: str,
        pod: str,
        container: str | None,
        tail_lines: int,
        previous: bool,
    ) -> str:
        kwargs: dict[str, Any] = {
            "tail_lines": tail_lines,
            "previous": previous,
            "limit_bytes": MAX_LOG_BYTES,
        }
        if container:
            kwargs["container"] = container
        return self._call(self._core.read_namespaced_pod_log, pod, namespace, **kwargs)
