"""End-to-end tests: a real MCP client talks to the server over stdio, and the
server talks to a real kind cluster with the intentionally broken workloads.

Setup:  make cluster-up demo-broken   (wait ~1 min)
Run:    make test-integration
"""

import asyncio
import json
import os
import sys
import time
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

import pytest
from kubernetes import client as k8s
from kubernetes import config as k8s_config
from mcp import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

pytestmark = pytest.mark.integration

CONTEXT = "kind-infra-mcp"
NAMESPACE = "demo"
EXPECTED_PROBLEMS = {
    "crashloop": "CrashLoopBackOff",
    "oom": "OOMKilled",
    "bad-image": {"ErrImagePull", "ImagePullBackOff"},
    "pending": "Pending (Unschedulable)",
    "config-error": "CreateContainerConfigError",
}


def _cluster_ready() -> str | None:
    """Return a skip reason, or None if the kind cluster and demo namespace exist."""
    try:
        api = k8s_config.new_client_from_config(context=CONTEXT, persist_config=False)
        k8s.CoreV1Api(api).read_namespace(NAMESPACE, _request_timeout=5)
    except Exception as exc:
        return f"kind cluster '{CONTEXT}' with namespace '{NAMESPACE}' not available: {exc}"
    return None


@pytest.fixture(scope="module", autouse=True)
def _require_cluster() -> None:
    if reason := _cluster_ready():
        pytest.skip(reason)


@pytest.fixture
def server_env(tmp_path: Path) -> tuple[dict[str, str], Path]:
    audit_log = tmp_path / "audit.log"
    config = tmp_path / "config.yaml"
    config.write_text(
        f"kubernetes:\n  context: {CONTEXT}\n  allowed_namespaces: [{NAMESPACE}]\n"
        f"audit:\n  log_path: {audit_log}\n"
    )
    env = {k: os.environ[k] for k in ("PATH", "HOME", "KUBECONFIG") if k in os.environ}
    env["INFRA_MCP_CONFIG"] = str(config)
    return env, audit_log


Session = Callable[[str, dict[str, Any]], Awaitable[tuple[bool, dict[str, Any]]]]


def with_session(env: dict[str, str], scenario: Callable[[Session], Awaitable[None]]) -> None:
    """Spawn the server as a subprocess and run `scenario` against it over stdio."""
    params = StdioServerParameters(command=sys.executable, args=["-m", "infra_mcp.server"], env=env)

    async def main() -> None:
        async with stdio_client(params) as (read, write), ClientSession(read, write) as session:
            await session.initialize()

            async def call(tool: str, args: dict[str, Any]) -> tuple[bool, dict[str, Any]]:
                result = await session.call_tool(tool, args)
                if result.is_error:
                    text = result.content[0].text  # type: ignore[union-attr]
                    return True, json.loads(text.split(": ", 1)[1])
                assert result.structured_content is not None
                return False, result.structured_content

            await scenario(call)

    asyncio.run(main())


def test_status_lists_demo_workloads(server_env: tuple[dict[str, str], Path]) -> None:
    async def scenario(call: Session) -> None:
        is_error, result = await call("k8s_status", {"namespace": NAMESPACE})
        assert not is_error
        deployments = {d["name"]: d for d in result["deployments"]}
        assert set(deployments) >= {"healthy", *EXPECTED_PROBLEMS}
        assert deployments["healthy"]["healthy"] is True
        assert deployments["crashloop"]["healthy"] is False

    with_session(server_env[0], scenario)


def test_diagnose_finds_every_planted_failure(server_env: tuple[dict[str, str], Path]) -> None:
    """Failures take a while to surface after `make demo-broken`, so poll."""
    deadline = time.monotonic() + 150
    found: dict[str, str] = {}

    async def scenario(call: Session) -> None:
        nonlocal found
        while True:
            is_error, result = await call("k8s_diagnose", {"namespace": NAMESPACE})
            assert not is_error
            found = {f["pod"].rsplit("-", 2)[0]: f["problem"] for f in result["findings"]}
            missing = [
                app
                for app, problem in EXPECTED_PROBLEMS.items()
                if found.get(app) not in (problem if isinstance(problem, set) else {problem})
            ]
            if not missing or time.monotonic() > deadline:
                break
            await asyncio.sleep(5)
        assert not missing, f"not detected: {missing}; found: {found}"
        assert all(p.startswith("healthy-") for p in result["healthy_pods"])
        crash = next(f for f in result["findings"] if f["pod"].startswith("crashloop-"))
        assert "DATABASE_URL not set" in crash["evidence"]["crash_logs"]
        assert "SuperSecret123" not in crash["evidence"]["crash_logs"]

    with_session(server_env[0], scenario)


def test_crash_logs_are_redacted(server_env: tuple[dict[str, str], Path]) -> None:
    async def scenario(call: Session) -> None:
        _, status = await call("k8s_status", {"namespace": NAMESPACE})
        pod = next(p for p in status["pods"] if p["name"].startswith("crashloop-"))
        # Waiting to restart -> crash is in the previous instance; still terminated
        # (reason "Error") -> it's the current one.
        previous = pod["reason"] == "CrashLoopBackOff"
        is_error, result = await call(
            "k8s_logs", {"namespace": NAMESPACE, "pod": pod["name"], "previous": previous}
        )
        assert not is_error
        assert "DATABASE_URL not set" in result["logs"]
        assert "SuperSecret123" not in result["logs"]
        assert result["redactions"] >= 1

    with_session(server_env[0], scenario)


def test_describe_masks_env_values(server_env: tuple[dict[str, str], Path]) -> None:
    async def scenario(call: Session) -> None:
        is_error, result = await call(
            "k8s_describe", {"namespace": NAMESPACE, "kind": "deploy", "name": "healthy"}
        )
        assert not is_error
        container = result["object"]["spec"]["template"]["spec"]["containers"][0]
        assert container["env"] == [{"name": "LOG_LEVEL", "value": "***"}]

    with_session(server_env[0], scenario)


def test_guardrails_and_audit_trail(server_env: tuple[dict[str, str], Path]) -> None:
    env, audit_log = server_env

    async def scenario(call: Session) -> None:
        is_error, error = await call("k8s_status", {"namespace": "kube-system"})
        assert is_error
        assert error["error"]["code"] == "NAMESPACE_NOT_ALLOWED"

        is_error, error = await call(
            "k8s_describe", {"namespace": NAMESPACE, "kind": "secret", "name": "anything"}
        )
        assert is_error
        assert error["error"]["code"] == "KIND_NOT_ALLOWED"

        is_error, error = await call(
            "k8s_describe", {"namespace": NAMESPACE, "kind": "pod", "name": "ghost"}
        )
        assert is_error
        assert error["error"]["code"] == "NOT_FOUND"

    with_session(env, scenario)
    records = [json.loads(line) for line in audit_log.read_text().splitlines()]
    assert [(r["tool"], r["status"]) for r in records] == [
        ("k8s_status", "denied"),
        ("k8s_describe", "denied"),
        ("k8s_describe", "error"),
    ]
