from datetime import UTC, datetime

import pytest
from tests.fakes import FakeK8sReader, pod

from infra_mcp.config import Config
from infra_mcp.errors import ErrorCode, InfraMCPError
from infra_mcp.guardrails import Guardrails
from infra_mcp.tools.k8s import K8sTools, format_age, pod_problem_reason

NOW = datetime(2026, 1, 1, 2, 30, tzinfo=UTC)

CRASHING = pod(
    "api-1",
    container_statuses=[
        {
            "name": "app",
            "ready": False,
            "restartCount": 7,
            "state": {"waiting": {"reason": "CrashLoopBackOff"}},
        }
    ],
)
PENDING = pod(
    "batch-1",
    phase="Pending",
    container_statuses=[],
    conditions=[{"type": "PodScheduled", "status": "False", "reason": "Unschedulable"}],
)
DEPLOYMENT = {
    "metadata": {"name": "api", "creationTimestamp": "2026-01-01T00:00:00Z"},
    "spec": {"replicas": 2},
    "status": {"readyReplicas": 1, "updatedReplicas": 2, "availableReplicas": 1},
}


def make_tools(config: Config, reader: FakeK8sReader) -> K8sTools:
    return K8sTools(reader, Guardrails(config), clock=lambda: NOW)


def test_status_summarizes_namespace(config: Config) -> None:
    reader = FakeK8sReader(pods=[pod("web-1"), CRASHING], deployments=[DEPLOYMENT])
    result = make_tools(config, reader).status("demo")

    assert result["summary"] == {
        "deployments": 1,
        "deployments_unhealthy": 1,
        "pods": 2,
        "pods_with_problems": 1,
    }
    assert result["deployments"][0] == {
        "name": "api",
        "ready": "1/2",
        "up_to_date": 2,
        "available": 1,
        "healthy": False,
        "age": "2h",
    }
    crashing = result["pods"][1]
    assert crashing["ready"] == "0/1"
    assert crashing["restarts"] == 7
    assert crashing["reason"] == "CrashLoopBackOff"
    assert result["truncated"] is False


def test_status_denies_namespace_before_calling_the_api(config: Config) -> None:
    reader = FakeK8sReader()
    with pytest.raises(InfraMCPError) as info:
        make_tools(config, reader).status("kube-system")
    assert info.value.code == ErrorCode.NAMESPACE_NOT_ALLOWED
    assert reader.calls == []


def test_status_truncates_long_lists(config: Config) -> None:
    reader = FakeK8sReader(pods=[pod(f"p-{i}") for i in range(10)])
    result = make_tools(config, reader).status("demo")
    assert len(result["pods"]) == 3  # max_items in the test config
    assert result["truncated"] is True


@pytest.mark.parametrize(
    ("p", "reason"),
    [
        (pod("ok"), None),
        (CRASHING, "CrashLoopBackOff"),
        (PENDING, "Unschedulable"),
        (
            pod(
                "done",
                container_statuses=[
                    {
                        "name": "app",
                        "state": {"terminated": {"exitCode": 137, "reason": "OOMKilled"}},
                    }
                ],
            ),
            "OOMKilled",
        ),
    ],
)
def test_pod_problem_reason(p: dict, reason: str | None) -> None:
    assert pod_problem_reason(p) == reason


@pytest.mark.parametrize(
    ("ts", "age"),
    [
        ("2026-01-01T02:29:15Z", "45s"),
        ("2026-01-01T02:18:00Z", "12m"),
        ("2025-12-27T02:30:00Z", "5d"),
        (None, None),
    ],
)
def test_format_age(ts: str | None, age: str | None) -> None:
    assert format_age(ts, NOW) == age
