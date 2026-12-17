import pytest

from infra_mcp.config import Config


@pytest.fixture
def config() -> Config:
    return Config.model_validate(
        {
            "kubernetes": {"context": "kind-test", "allowed_namespaces": ["demo", "staging"]},
            "limits": {"max_log_lines": 200, "max_items": 3},
        }
    )
