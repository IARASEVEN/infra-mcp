import pytest

from infra_mcp.config import Config
from infra_mcp.errors import ErrorCode, InfraMCPError
from infra_mcp.guardrails import Guardrails


@pytest.fixture
def guard(config: Config) -> Guardrails:
    return Guardrails(config)


def test_allowed_namespace_passes(guard: Guardrails) -> None:
    assert guard.require_namespace("demo") == "demo"


@pytest.mark.parametrize("namespace", ["kube-system", "default", "Demo", "demo ", ""])
def test_other_namespaces_are_denied(guard: Guardrails, namespace: str) -> None:
    with pytest.raises(InfraMCPError) as info:
        guard.require_namespace(namespace)
    assert info.value.code == ErrorCode.NAMESPACE_NOT_ALLOWED
    assert info.value.is_denial
    assert "demo, staging" in (info.value.hint or "")


@pytest.mark.parametrize("name", ["web", "web-7d9f8c-abcde", "my.app-1"])
def test_valid_names(name: str) -> None:
    assert Guardrails.require_valid_name(name) == name


@pytest.mark.parametrize("name", ["", "Web", "web_1", "../etc", "-web", "a" * 254, "web;rm"])
def test_invalid_names(name: str) -> None:
    with pytest.raises(InfraMCPError) as info:
        Guardrails.require_valid_name(name)
    assert info.value.code == ErrorCode.INVALID_ARGUMENT


@pytest.mark.parametrize(
    ("kind", "canonical"),
    [("pod", "pod"), ("Pods", "pod"), ("deploy", "deployment"), ("svc", "service")],
)
def test_kind_aliases_are_normalized(kind: str, canonical: str) -> None:
    assert Guardrails.require_kind(kind) == canonical


@pytest.mark.parametrize("kind", ["secret", "Secrets", "configmap", "cm"])
def test_sensitive_kinds_are_denied(kind: str) -> None:
    with pytest.raises(InfraMCPError) as info:
        Guardrails.require_kind(kind)
    assert info.value.code == ErrorCode.KIND_NOT_ALLOWED
    assert "credentials" in info.value.message


def test_unknown_kind_is_denied() -> None:
    with pytest.raises(InfraMCPError, match="not supported"):
        Guardrails.require_kind("clusterrolebinding")


def test_log_lines_are_capped(guard: Guardrails) -> None:
    assert guard.clamp_log_lines(50) == 50
    assert guard.clamp_log_lines(10_000) == 200


@pytest.mark.parametrize("value", [0, -5])
def test_non_positive_log_lines_rejected(guard: Guardrails, value: int) -> None:
    with pytest.raises(InfraMCPError):
        guard.clamp_log_lines(value)


def test_cap_items(guard: Guardrails) -> None:
    assert guard.cap_items([1, 2]) == ([1, 2], False)
    assert guard.cap_items([1, 2, 3, 4, 5]) == ([1, 2, 3], True)


@pytest.mark.parametrize("value", [None, "", " ", "\t\n "])
def test_blank_optional_name_is_omitted(value: str | None) -> None:
    # The MCP Inspector sends "" for an optional field left empty.
    assert Guardrails.optional_name(value) is None


def test_optional_name_is_validated_when_given() -> None:
    assert Guardrails.optional_name("api-1") == "api-1"
    with pytest.raises(InfraMCPError) as info:
        Guardrails.optional_name("A B")
    assert info.value.code == ErrorCode.INVALID_ARGUMENT
