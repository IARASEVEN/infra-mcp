from typing import Any

import pytest
from tests.fakes import event, pod

from infra_mcp.tools.k8s_diagnose_rules import diagnose_pod


def crashing(exit_code: int, reason: str = "Error", **spec: Any) -> dict[str, Any]:
    return pod(
        "api-1",
        containers=[{"name": "app", "image": "api:1", **spec}],
        container_statuses=[
            {
                "name": "app",
                "ready": False,
                "restartCount": 6,
                "state": {"waiting": {"reason": "CrashLoopBackOff"}},
                "lastState": {"terminated": {"exitCode": exit_code, "reason": reason}},
            }
        ],
    )


def waiting(reason: str, message: str = "", image: str = "nginx:nope") -> dict[str, Any]:
    return pod(
        "web-1",
        phase="Pending",
        containers=[{"name": "app", "image": image}],
        container_statuses=[
            {
                "name": "app",
                "ready": False,
                "restartCount": 0,
                "state": {"waiting": {"reason": reason, "message": message}},
            }
        ],
    )


def test_healthy_pod_has_no_findings() -> None:
    assert diagnose_pod(pod("ok"), []) == []


@pytest.mark.parametrize(
    ("exit_code", "keyword"),
    [(0, "keep running"), (1, "configuration"), (127, "not found"), (42, "exit code 42")],
)
def test_crash_loop_explains_exit_code(exit_code: int, keyword: str) -> None:
    [finding] = diagnose_pod(crashing(exit_code), [])
    assert finding.problem == "CrashLoopBackOff"
    assert finding.severity == "critical"
    assert finding.container == "app"
    assert keyword in finding.probable_cause
    assert finding.evidence["last_exit_code"] == exit_code
    assert finding.evidence["restart_count"] == 6


def terminated_now(exit_code: int, reason: str, restart_policy: str | None = None) -> dict:
    p = pod(
        "api-1",
        container_statuses=[
            {
                "name": "app",
                "ready": False,
                "restartCount": 4,
                "state": {"terminated": {"exitCode": exit_code, "reason": reason}},
                "lastState": {"terminated": {"exitCode": exit_code, "reason": reason}},
            }
        ],
    )
    if restart_policy:
        p["spec"]["restartPolicy"] = restart_policy
    return p


def test_crash_loop_detected_while_still_terminated_during_backoff() -> None:
    """Seen on a real kind cluster: during back-off the state stays `terminated`
    (kubectl shows STATUS=Error) instead of `waiting: CrashLoopBackOff`."""
    [finding] = diagnose_pod(terminated_now(1, "Error"), [])
    assert finding.problem == "CrashLoopBackOff"
    assert finding.evidence["last_exit_code"] == 1


def test_completed_job_container_is_not_a_crash() -> None:
    assert diagnose_pod(terminated_now(0, "Completed", "OnFailure"), []) == []
    assert diagnose_pod(terminated_now(0, "Completed", "Never"), []) == []


def test_failed_on_failure_container_is_a_crash() -> None:
    [finding] = diagnose_pod(terminated_now(2, "Error", "OnFailure"), [])
    assert finding.problem == "CrashLoopBackOff"


def test_crash_loop_blames_failing_liveness_probe() -> None:
    events = [event("Pod", "api-1", "Unhealthy", "Liveness probe failed: HTTP 500")]
    [finding] = diagnose_pod(crashing(137), events)
    assert "liveness probe is failing" in finding.probable_cause
    assert finding.evidence["probe_failures"] == ["Liveness probe failed: HTTP 500"]


def test_oom_in_crash_loop_is_reported_once_as_oom() -> None:
    p = crashing(137, "OOMKilled", resources={"limits": {"memory": "32Mi"}})
    [finding] = diagnose_pod(p, [])
    assert finding.problem == "OOMKilled"
    assert finding.severity == "critical"
    assert "32Mi" in finding.probable_cause
    assert finding.evidence["memory_limit"] == "32Mi"


def test_recovered_oom_is_a_warning() -> None:
    p = pod(
        "api-1",
        container_statuses=[
            {
                "name": "app",
                "ready": True,
                "restartCount": 1,
                "state": {"running": {}},
                "lastState": {"terminated": {"exitCode": 137, "reason": "OOMKilled"}},
            }
        ],
    )
    [finding] = diagnose_pod(p, [])
    assert (finding.problem, finding.severity) == ("OOMKilled", "warning")
    assert "no memory limit" in finding.probable_cause


@pytest.mark.parametrize(
    ("message", "keyword"),
    [
        (
            'failed to resolve reference "docker.io/library/nginx:nope": not found',
            "does not exist",
        ),
        (
            "pull access denied, repository does not exist or may require authorization: "
            "authorization failed: 401 Unauthorized",
            "credentials",
        ),
        ("dial tcp: lookup registry.internal: no such host", "can't reach"),
    ],
)
def test_image_pull_classifies_cause(message: str, keyword: str) -> None:
    [finding] = diagnose_pod(waiting("ErrImagePull", message), [])
    assert finding.problem == "ErrImagePull"
    assert keyword in finding.probable_cause
    assert finding.evidence["image"] == "nginx:nope"


def test_image_pull_backoff_uses_event_message() -> None:
    events = [event("Pod", "web-1", "Failed", "Failed to pull image: manifest unknown")]
    [finding] = diagnose_pod(waiting("ImagePullBackOff", "Back-off pulling image"), events)
    assert "does not exist" in finding.probable_cause


def test_invalid_image_name() -> None:
    [finding] = diagnose_pod(waiting("InvalidImageName", image="NGINX:Latest"), [])
    assert "malformed" in finding.probable_cause


def test_missing_secret_reference() -> None:
    [finding] = diagnose_pod(
        waiting("CreateContainerConfigError", 'secret "db-credentials" not found'), []
    )
    assert finding.problem == "CreateContainerConfigError"
    assert finding.evidence["message"] == 'secret "db-credentials" not found'


def pending(message: str) -> dict[str, Any]:
    return pod(
        "batch-1",
        phase="Pending",
        containers=[{"name": "app", "resources": {"requests": {"cpu": "64"}}}],
        container_statuses=[],
        conditions=[
            {
                "type": "PodScheduled",
                "status": "False",
                "reason": "Unschedulable",
                "message": message,
            }
        ],
    )


@pytest.mark.parametrize(
    ("message", "keyword"),
    [
        ("0/1 nodes are available: 1 Insufficient cpu.", "enough free cpu for"),
        ("0/1 nodes are available: 1 Insufficient nvidia.com/gpu.", "free nvidia.com/gpu for"),
        ("0/3 nodes are available: 3 node(s) had untolerated taint {gpu: true}.", "taints"),
        (
            "0/2 nodes are available: 2 node(s) didn't match Pod's node affinity/selector.",
            "nodeSelector",
        ),
        ('0/1 nodes are available: persistentvolumeclaim "data" not found.', "PersistentVolume"),
        ("something new the scheduler says", "can't place"),
    ],
)
def test_unschedulable_explains_why(message: str, keyword: str) -> None:
    [finding] = diagnose_pod(pending(message), [])
    assert finding.problem == "Pending (Unschedulable)"
    assert keyword in finding.probable_cause
    assert finding.evidence["resource_requests"] == {"app": {"cpu": "64"}}


def test_unschedulable_reports_every_cause() -> None:
    [finding] = diagnose_pod(
        pending("0/2 nodes are available: 1 Insufficient memory, 1 node(s) had untolerated taint."),
        [],
    )
    assert "memory" in finding.probable_cause and "taints" in finding.probable_cause
    assert len(finding.suggested_next_steps) == 2


def test_pending_but_scheduled_is_not_unschedulable() -> None:
    p = pod(
        "x",
        phase="Pending",
        container_statuses=[],
        conditions=[{"type": "PodScheduled", "status": "True"}],
    )
    assert diagnose_pod(p, []) == []


def test_to_dict_drops_empty_container() -> None:
    [finding] = diagnose_pod(pending("Insufficient cpu"), [])
    assert "container" not in finding.to_dict()
