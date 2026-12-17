from pathlib import Path

import pytest

from infra_mcp.config import CONFIG_ENV_VAR, ConfigError, load_config

VALID = """
kubernetes:
  context: kind-infra-mcp
  allowed_namespaces: [demo, staging]
"""


def write(tmp_path: Path, content: str) -> Path:
    path = tmp_path / "config.yaml"
    path.write_text(content)
    return path


def test_valid_config_applies_defaults(tmp_path: Path) -> None:
    config = load_config(write(tmp_path, VALID))
    assert config.kubernetes.context == "kind-infra-mcp"
    assert config.kubernetes.allowed_namespaces == ("demo", "staging")
    assert config.audit.log_path == Path("audit.log")
    assert config.limits.max_log_lines == 500


def test_reads_path_from_env_var(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(CONFIG_ENV_VAR, str(write(tmp_path, VALID)))
    assert load_config().kubernetes.context == "kind-infra-mcp"


def test_missing_env_var_is_an_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(CONFIG_ENV_VAR, raising=False)
    with pytest.raises(ConfigError, match=CONFIG_ENV_VAR):
        load_config()


def test_missing_file_is_an_error(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="not found"):
        load_config(tmp_path / "nope.yaml")


def test_example_config_is_valid() -> None:
    example = Path(__file__).parents[2] / "config.example.yaml"
    assert load_config(example).kubernetes.allowed_namespaces == ("demo",)


@pytest.mark.parametrize(
    ("content", "expected"),
    [
        ("- just\n- a list\n", "mapping"),
        ("kubernetes: [unclosed", "not valid YAML"),
        ("kubernetes:\n  allowed_namespaces: [demo]\n", "context"),
        ("kubernetes:\n  context: c\n  allowed_namespaces: []\n", "allowed_namespaces"),
        ("kubernetes:\n  context: c\n  allowed_namespaces: [Demo_NS]\n", "invalid namespace"),
        ("kubernetes:\n  context: c\n  allowed_namespaces: [a, a]\n", "duplicates"),
        # typo'd key must fail, not be silently ignored
        ("kubernetes:\n  context: c\n  allowed_namespace: [demo]\n", "allowed_namespace"),
        (VALID + "limits:\n  max_log_lines: 0\n", "max_log_lines"),
    ],
)
def test_invalid_configs_are_rejected(tmp_path: Path, content: str, expected: str) -> None:
    with pytest.raises(ConfigError, match=expected):
        load_config(write(tmp_path, content))


def test_config_is_immutable(tmp_path: Path) -> None:
    config = load_config(write(tmp_path, VALID))
    with pytest.raises(ValueError):
        config.kubernetes.allowed_namespaces = ("kube-system",)  # type: ignore[misc]
