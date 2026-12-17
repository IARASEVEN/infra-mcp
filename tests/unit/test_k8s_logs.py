import pytest
from tests.fakes import FakeK8sReader

from infra_mcp.config import Config
from infra_mcp.errors import ErrorCode, InfraMCPError
from infra_mcp.guardrails import Guardrails
from infra_mcp.tools.k8s import K8sTools

LOG = "\n".join(f"line {i}" for i in range(1, 11)) + "\nconnecting with password=hunter2"


@pytest.fixture
def reader() -> FakeK8sReader:
    return FakeK8sReader(logs={("api-1", False): LOG, ("api-1", True): "panic: boom"})


def test_logs_are_tailed_and_redacted(config: Config, reader: FakeK8sReader) -> None:
    result = K8sTools(reader, Guardrails(config)).logs("demo", "api-1", tail_lines=2)
    assert result["logs"] == "line 10\nconnecting with password=***"
    assert result["redactions"] == 1
    assert "hunter2" not in str(result)


def test_previous_container_logs(config: Config, reader: FakeK8sReader) -> None:
    result = K8sTools(reader, Guardrails(config)).logs("demo", "api-1", previous=True)
    assert result["logs"] == "panic: boom"


def test_tail_lines_capped_by_config(config: Config, reader: FakeK8sReader) -> None:
    result = K8sTools(reader, Guardrails(config)).logs("demo", "api-1", tail_lines=99_999)
    assert result["tail_lines"] == 200
    assert reader.calls[-1][1][3] == 200  # the API was asked for the capped value


@pytest.mark.parametrize(
    ("kwargs", "code"),
    [
        ({"namespace": "kube-system", "pod": "api-1"}, ErrorCode.NAMESPACE_NOT_ALLOWED),
        ({"namespace": "demo", "pod": "../../etc"}, ErrorCode.INVALID_ARGUMENT),
        ({"namespace": "demo", "pod": "api-1", "container": "A B"}, ErrorCode.INVALID_ARGUMENT),
        ({"namespace": "demo", "pod": "api-1", "tail_lines": 0}, ErrorCode.INVALID_ARGUMENT),
    ],
)
def test_rejected_before_api_call(
    config: Config, reader: FakeK8sReader, kwargs: dict, code: ErrorCode
) -> None:
    with pytest.raises(InfraMCPError) as info:
        K8sTools(reader, Guardrails(config)).logs(**kwargs)
    assert info.value.code == code
    assert reader.calls == []


def test_missing_pod_is_not_found(config: Config, reader: FakeK8sReader) -> None:
    with pytest.raises(InfraMCPError) as info:
        K8sTools(reader, Guardrails(config)).logs("demo", "ghost")
    assert info.value.code == ErrorCode.NOT_FOUND


def test_kubelet_missing_logs_message_becomes_not_found(config: Config) -> None:
    reader = FakeK8sReader(logs={("api-1", True): "unable to retrieve container logs for x://y"})
    with pytest.raises(InfraMCPError) as info:
        K8sTools(reader, Guardrails(config)).logs("demo", "api-1", previous=True)
    assert info.value.code == ErrorCode.NOT_FOUND
    assert "previous=false" in (info.value.hint or "")


@pytest.mark.parametrize("blank", ["", "   "])
def test_blank_container_means_default_container(
    config: Config, reader: FakeK8sReader, blank: str
) -> None:
    """Regression: a blank optional container is treated as omitted, not rejected."""
    result = K8sTools(reader, Guardrails(config)).logs("demo", "api-1", container=blank)
    assert result["container"] is None
    assert reader.calls[-1][1][2] is None  # the API was called without a container
