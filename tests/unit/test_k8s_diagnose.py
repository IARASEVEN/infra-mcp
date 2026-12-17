import pytest
from tests.fakes import FakeK8sReader, event, pod

from infra_mcp.config import Config
from infra_mcp.errors import ErrorCode, InfraMCPError
from infra_mcp.guardrails import Guardrails
from infra_mcp.tools.k8s import K8sTools

CRASHING = pod(
    "api-1",
    container_statuses=[
        {
            "name": "app",
            "ready": False,
            "restartCount": 4,
            "state": {"waiting": {"reason": "CrashLoopBackOff"}},
            "lastState": {"terminated": {"exitCode": 1, "reason": "Error"}},
        }
    ],
)
PENDING = pod(
    "batch-1",
    phase="Pending",
    container_statuses=[],
    conditions=[{"type": "PodScheduled", "status": "False", "reason": "Unschedulable"}],
)


def tools(config: Config, reader: FakeK8sReader) -> K8sTools:
    return K8sTools(reader, Guardrails(config))


def test_diagnose_namespace(config: Config) -> None:
    reader = FakeK8sReader(
        pods=[pod("web-1"), CRASHING, PENDING],
        events=[
            event(
                "Pod", "batch-1", "FailedScheduling", "0/1 nodes are available: Insufficient cpu"
            ),
            event("Pod", "web-1", "Pulled", "ok", "Normal"),
        ],
        logs={("api-1", True): "boot\nERROR: DATABASE_URL not set, password=hunter2"},
    )
    result = tools(config, reader).diagnose("demo")

    assert result["pods_checked"] == 3
    assert result["pods_with_findings"] == 2
    assert result["healthy_pods"] == ["web-1"]
    by_pod = {f["pod"]: f for f in result["findings"]}
    assert by_pod["api-1"]["problem"] == "CrashLoopBackOff"
    assert by_pod["api-1"]["evidence"]["crash_logs"] == (
        "boot\nERROR: DATABASE_URL not set, password=***"
    )
    # events are routed to the right pod
    assert "cpu" in by_pod["batch-1"]["probable_cause"]


def test_diagnose_single_pod(config: Config) -> None:
    reader = FakeK8sReader(pods=[pod("web-1"), CRASHING])
    result = tools(config, reader).diagnose("demo", pod="api-1")
    assert result["pods_checked"] == 1
    assert ("list_pods", ("demo",)) not in reader.calls


def test_missing_logs_do_not_break_diagnosis(config: Config) -> None:
    result = tools(config, FakeK8sReader(pods=[CRASHING])).diagnose("demo")
    assert "crash_logs" not in result["findings"][0]["evidence"]


def test_crash_logs_come_from_current_instance_while_terminated(config: Config) -> None:
    still_terminated = pod(
        "api-1",
        container_statuses=[
            {
                "name": "app",
                "restartCount": 5,
                "state": {"terminated": {"exitCode": 1, "reason": "Error"}},
            }
        ],
    )
    reader = FakeK8sReader(
        pods=[still_terminated],
        logs={
            ("api-1", False): "ERROR: boom",
            ("api-1", True): "unable to retrieve container logs for containerd://abc",
        },
    )
    result = tools(config, reader).diagnose("demo")
    assert result["findings"][0]["evidence"]["crash_logs"] == "ERROR: boom"


def test_all_healthy(config: Config) -> None:
    result = tools(config, FakeK8sReader(pods=[pod("web-1")])).diagnose("demo")
    assert result["findings"] == []
    assert result["message"] == "No known failure patterns detected."


def test_diagnose_denied_namespace(config: Config) -> None:
    reader = FakeK8sReader()
    with pytest.raises(InfraMCPError) as info:
        tools(config, reader).diagnose("kube-system")
    assert info.value.code == ErrorCode.NAMESPACE_NOT_ALLOWED
    assert reader.calls == []


@pytest.mark.parametrize("blank", ["", "   "])
def test_blank_pod_scans_whole_namespace(config: Config, blank: str) -> None:
    """Regression: the MCP Inspector sends "pod": "" when the field is left empty."""
    reader = FakeK8sReader(pods=[pod("web-1"), CRASHING])
    result = tools(config, reader).diagnose("demo", pod=blank)
    assert result["pods_checked"] == 2
    assert ("list_pods", ("demo",)) in reader.calls
