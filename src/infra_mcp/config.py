"""Configuration loading and validation.

The config file is the security boundary of the server: it decides which
cluster context and namespaces an agent may touch. Design choices:

- **No permissive defaults.** There is no fallback config; if the file is
  missing or invalid the server refuses to start.
- **Strict schema.** Unknown keys are rejected (`extra="forbid"`) so a typo
  like `allowed_namespace:` fails loudly instead of being silently ignored.
- **Immutable.** Models are frozen so nothing can widen the allowlist at runtime.
"""

import os
import re
from pathlib import Path
from typing import Annotated

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

CONFIG_ENV_VAR = "INFRA_MCP_CONFIG"

# RFC 1123 label, the same rule Kubernetes applies to namespace names.
_NAMESPACE_RE = re.compile(r"^[a-z0-9]([-a-z0-9]*[a-z0-9])?$")


class ConfigError(Exception):
    """Raised at startup when the configuration cannot be loaded or is invalid."""


class _StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class KubernetesConfig(_StrictModel):
    context: Annotated[str, Field(min_length=1)]
    """Kube context to use. Pinned explicitly so the server never follows
    whatever `kubectl config current-context` happens to point at."""

    kubeconfig: Path | None = None
    """Optional kubeconfig path; defaults to the client's usual lookup (~/.kube/config)."""

    allowed_namespaces: Annotated[tuple[str, ...], Field(min_length=1)]
    """Explicit namespace allowlist. No wildcards by design."""

    @field_validator("allowed_namespaces")
    @classmethod
    def _validate_namespaces(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        invalid = [ns for ns in value if len(ns) > 63 or not _NAMESPACE_RE.match(ns)]
        if invalid:
            raise ValueError(f"invalid namespace name(s): {invalid}")
        if len(set(value)) != len(value):
            raise ValueError("allowed_namespaces contains duplicates")
        return value


class AuditConfig(_StrictModel):
    log_path: Path = Path("audit.log")


class LimitsConfig(_StrictModel):
    """Caps that keep tool responses small enough for an LLM context window."""

    max_log_lines: Annotated[int, Field(gt=0, le=5000)] = 500
    max_items: Annotated[int, Field(gt=0, le=1000)] = 100


class Config(_StrictModel):
    kubernetes: KubernetesConfig
    audit: AuditConfig = AuditConfig()
    limits: LimitsConfig = LimitsConfig()


def load_config(path: str | Path | None = None) -> Config:
    """Load config from `path`, or from $INFRA_MCP_CONFIG if not given."""
    if path is None:
        env_value = os.environ.get(CONFIG_ENV_VAR)
        if not env_value:
            raise ConfigError(
                f"No config file given. Set {CONFIG_ENV_VAR} to the path of your config.yaml "
                "(see config.example.yaml)."
            )
        path = env_value

    path = Path(path).expanduser()
    try:
        raw = yaml.safe_load(path.read_text())
    except FileNotFoundError as exc:
        raise ConfigError(f"Config file not found: {path}") from exc
    except yaml.YAMLError as exc:
        raise ConfigError(f"Config file is not valid YAML: {path}: {exc}") from exc

    if not isinstance(raw, dict):
        raise ConfigError(f"Config file must contain a YAML mapping at the top level: {path}")

    try:
        return Config.model_validate(raw)
    except ValidationError as exc:
        raise ConfigError(f"Invalid config in {path}:\n{exc}") from exc
