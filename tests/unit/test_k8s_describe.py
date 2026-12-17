from datetime import UTC, datetime
from typing import Any

import pytest
from tests.fakes import FakeK8sReader, event

from infra_mcp.config import Config
from infra_mcp.errors import ErrorCode, InfraMCPError
from infra_mcp.guardrails import Guardrails
from infra_mcp.tools.k8s import K8sTools, sanitize_object

NOW = datetime(2026, 1, 1, 0, 10, tzinfo=UTC)


def deployment() -> dict[str, Any]:
    return {
        "kind": "Deployment",
        "metadata": {
            "name": "api",
            "managedFields": [{"manager": "kubectl"}],
            "annotations": {
                "kubectl.kubernetes.io/last-applied-configuration": '{"env":"DB_PASS=x"}',
                "example.com/api-token": "abc123",
                "team": "payments",
            },
        },
        "spec": {
            "replicas": 2,
            "template": {
                "spec": {
                    "initContainers": [{"name": "init", "env": [{"name": "X", "value": "1"}]}],
                    "containers": [
                        {
                            "name": "app",
                            "image": "api:1.2",
                            "args": ["--port=8080", "--db-password=hunter2"],
                            "env": [
                                {"name": "LOG_LEVEL", "value": "debug"},
                                {"name": "DB_URL", "value": "postgres://u:p@db/app"},
                                {
                                    "name": "DB_PASS",
                                    "valueFrom": {
                                        "secretKeyRef": {"name": "db", "key": "password"}
                                    },
                                },
                            ],
                            "envFrom": [{"secretRef": {"name": "api-secrets"}}],
                        }
                    ],
                }
            },
        },
        "status": {"readyReplicas": 1},
        "apiVersion": "apps/v1",
    }


def test_sanitize_masks_secrets_and_drops_noise() -> None:
    obj, count = sanitize_object(deployment())
    meta, pod_spec = obj["metadata"], obj["spec"]["template"]["spec"]
    container = pod_spec["containers"][0]

    assert "managedFields" not in meta
    assert "kubectl.kubernetes.io/last-applied-configuration" not in meta["annotations"]
    assert meta["annotations"]["example.com/api-token"] == "***"
    assert meta["annotations"]["team"] == "payments"

    assert [e.get("value") for e in container["env"]] == ["***", "***", None]
    assert container["env"][2]["valueFrom"]["secretKeyRef"]["name"] == "db"  # ref kept
    assert container["envFrom"] == [{"secretRef": {"name": "api-secrets"}}]
    assert container["args"] == ["--port=8080", "--db-password=***"]
    assert pod_spec["initContainers"][0]["env"][0]["value"] == "***"

    assert "hunter2" not in str(obj) and "u:p@" not in str(obj)
    assert count == 5  # 1 annotation + 2 env values + 1 init env + 1 arg
    assert "apiVersion" not in obj


def test_sanitize_does_not_mutate_input() -> None:
    original = deployment()
    sanitize_object(original)
    assert original["metadata"]["annotations"]["example.com/api-token"] == "abc123"


def test_describe_returns_object_and_events(config: Config) -> None:
    reader = FakeK8sReader(
        objects={("deployment", "api"): deployment()},
        events=[
            event("Deployment", "api", "ScalingReplicaSet", "Scaled up to 2", "Normal"),
            event("Pod", "api-1", "BackOff", "unrelated pod event"),
        ],
    )
    result = K8sTools(reader, Guardrails(config), clock=lambda: NOW).describe(
        "demo", "deploy", "api"
    )
    assert result["kind"] == "deployment"
    assert result["object"]["spec"]["replicas"] == 2
    assert result["events"] == [
        {
            "type": "Normal",
            "reason": "ScalingReplicaSet",
            "message": "Scaled up to 2",
            "count": 1,
            "last_seen": "5m",
        }
    ]


@pytest.mark.parametrize(
    ("kind", "name", "code"),
    [
        ("secret", "db", ErrorCode.KIND_NOT_ALLOWED),
        ("configmap", "app", ErrorCode.KIND_NOT_ALLOWED),
        ("deployment", "Bad_Name", ErrorCode.INVALID_ARGUMENT),
    ],
)
def test_describe_rejections_happen_before_api(
    config: Config, kind: str, name: str, code: ErrorCode
) -> None:
    reader = FakeK8sReader()
    with pytest.raises(InfraMCPError) as info:
        K8sTools(reader, Guardrails(config)).describe("demo", kind, name)
    assert info.value.code == code
    assert reader.calls == []
