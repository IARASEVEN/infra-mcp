"""Rule engine behind k8s_diagnose.

Each rule is a pure function: (pod, its events) -> Finding | None. No I/O, so
every rule is unit-tested against plain dicts shaped like the API's JSON.

The rules encode the triage an SRE does by hand: read the waiting/terminated
reason, the exit code and the events, then map them to a probable cause and
next steps. Findings are *hypotheses with evidence*, not verdicts: we always
return the raw facts (exit code, event message...) the conclusion came from,
so the agent (and the human) can check the reasoning.
"""

import re
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from typing import Any, Literal

Severity = Literal["critical", "warning"]
Pod = dict[str, Any]
Event = dict[str, Any]


@dataclass(frozen=True)
class Finding:
    pod: str
    problem: str
    severity: Severity
    probable_cause: str
    suggested_next_steps: list[str]
    evidence: dict[str, Any] = field(default_factory=dict)
    container: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {k: v for k, v in asdict(self).items() if v is not None}


@dataclass(frozen=True)
class _ContainerCtx:
    pod: Pod
    name: str
    status: dict[str, Any]
    spec: dict[str, Any]
    events: list[Event]

    @property
    def pod_name(self) -> str:
        return self.pod["metadata"]["name"]

    @property
    def waiting(self) -> dict[str, Any]:
        return (self.status.get("state") or {}).get("waiting") or {}

    @property
    def last_terminated(self) -> dict[str, Any]:
        return (self.status.get("lastState") or {}).get("terminated") or {}

    @property
    def terminated(self) -> dict[str, Any]:
        return (self.status.get("state") or {}).get("terminated") or {}

    @property
    def state_name(self) -> str | None:
        """'waiting', 'running' or 'terminated'. Tells which log instance holds the crash."""
        return next(iter(self.status.get("state") or {}), None)

    @property
    def crash_termination(self) -> dict[str, Any] | None:
        """The termination that describes the ongoing crash loop, or None.

        A crash-looping container shows up in two ways depending on the moment
        (and Kubernetes version): `waiting: CrashLoopBackOff` with the crash in
        `lastState`, or still `terminated` (kubectl shows "Error") during the
        back-off. Whether a terminated container is "crashing" depends on the
        pod's restartPolicy: exit 0 under OnFailure is a normal completion.
        """
        if self.waiting.get("reason") == "CrashLoopBackOff":
            return self.last_terminated
        terminated = self.terminated
        if not terminated:
            return None
        policy = self.pod.get("spec", {}).get("restartPolicy") or "Always"
        if policy == "Always" or (policy == "OnFailure" and terminated.get("exitCode") != 0):
            return terminated
        return None


def _event_messages(events: list[Event], *reasons: str) -> list[str]:
    return [e.get("message", "") for e in events if e.get("reason") in reasons]


# --------------------------------------------------------------------------- #
# Container rules
# --------------------------------------------------------------------------- #

_EXIT_CODES: dict[int, tuple[str, list[str]]] = {
    0: (
        "The process exits successfully (code 0), but a Deployment expects it to keep "
        "running. The command probably finishes immediately or daemonizes into the background.",
        [
            "Check the container command/args: the main process must stay in the foreground.",
            "If this is a one-off task, run it as a Job instead of a Deployment.",
        ],
    ),
    1: (
        "Application error at startup (exit code 1): typically missing or invalid "
        "configuration, or a dependency (database, API) that isn't reachable.",
        [
            "Read the crash output in evidence.crash_logs (k8s_logs for more lines).",
            "Check the env vars and config the app expects (k8s_describe on the pod).",
        ],
    ),
    2: (
        "Invalid arguments or shell syntax error in the container command (exit code 2).",
        ["Check the container command/args in k8s_describe."],
    ),
    126: (
        "The command exists but can't be executed (exit code 126): missing execute "
        "permission or a binary for another CPU architecture.",
        ["Check file permissions in the image and that the image matches the node arch."],
    ),
    127: (
        "Command not found (exit code 127): the entrypoint/command doesn't exist in the image.",
        ["Check the command/args against what the image actually contains."],
    ),
    137: (
        "Killed with SIGKILL (exit code 137) without an OOMKilled reason: usually a failing "
        "liveness probe or a forced kill after a slow shutdown.",
        ["Look for 'Unhealthy' events and review the liveness probe and its timings."],
    ),
    139: (
        "Segmentation fault (exit code 139): the process crashed in native code.",
        ["Read previous logs; check native dependencies and the image architecture."],
    ),
    143: (
        "Terminated with SIGTERM (exit code 143): usually the kubelet restarting it after "
        "a failing liveness probe.",
        ["Look for 'Unhealthy' events and review the liveness probe and its timings."],
    ),
}


def crash_loop(ctx: _ContainerCtx) -> Finding | None:
    last = ctx.crash_termination
    if last is None:
        return None
    if last.get("reason") == "OOMKilled":
        return None  # reported, more precisely, by the oom_killed rule
    exit_code = last.get("exitCode")
    cause, steps = _EXIT_CODES.get(
        exit_code,
        (
            f"The container keeps exiting (exit code {exit_code}).",
            ["Read the crash output in evidence.crash_logs (k8s_logs for more lines)."],
        ),
    )
    evidence: dict[str, Any] = {
        "container_state": ctx.state_name,
        "restart_count": ctx.status.get("restartCount", 0),
        "last_exit_code": exit_code,
        "last_termination_reason": last.get("reason"),
        "last_finished_at": last.get("finishedAt"),
    }
    liveness = [m for m in _event_messages(ctx.events, "Unhealthy") if "Liveness" in m]
    if liveness:
        cause = (
            "The liveness probe is failing, so the kubelet keeps killing and restarting "
            "the container. The app may be slow to start, or the probe path/port is wrong."
        )
        steps = [
            "Compare the probe's path/port with what the app serves (k8s_describe).",
            "If startup is slow, add a startupProbe or raise initialDelaySeconds.",
        ]
        evidence["probe_failures"] = liveness[-3:]
    return Finding(
        pod=ctx.pod_name,
        container=ctx.name,
        problem="CrashLoopBackOff",
        severity="critical",
        probable_cause=cause,
        suggested_next_steps=steps,
        evidence=evidence,
    )


def oom_killed(ctx: _ContainerCtx) -> Finding | None:
    terminated = (
        ctx.last_terminated if ctx.last_terminated.get("reason") == "OOMKilled" else ctx.terminated
    )
    if terminated.get("reason") != "OOMKilled":
        return None
    resources = ctx.spec.get("resources") or {}
    limit = (resources.get("limits") or {}).get("memory")
    looping = ctx.crash_termination is not None
    if limit:
        cause = (
            f"The container exceeded its memory limit ({limit}) and was killed by the kernel "
            "OOM killer. Either the limit is too low for the workload or the app leaks memory."
        )
    else:
        cause = (
            "The container was OOM-killed with no memory limit set: the node itself ran out "
            "of memory."
        )
    return Finding(
        pod=ctx.pod_name,
        container=ctx.name,
        problem="OOMKilled",
        severity="critical" if looping else "warning",
        probable_cause=cause,
        suggested_next_steps=[
            "Check the app's real memory usage (metrics / kubectl top) against the limit.",
            "Raise resources.limits.memory if usage is legitimate; otherwise look for a leak.",
            "For JVM/Node apps, make sure heap size is derived from the container limit.",
        ],
        evidence={
            "container_state": ctx.state_name,
            "memory_limit": limit,
            "memory_request": (resources.get("requests") or {}).get("memory"),
            "restart_count": ctx.status.get("restartCount", 0),
            "exit_code": terminated.get("exitCode"),
            "currently_crash_looping": looping,
        },
    )


_IMAGE_REASONS = {"ErrImagePull", "ImagePullBackOff", "InvalidImageName"}
_IMAGE_CAUSES: list[tuple[tuple[str, ...], str, list[str]]] = [
    (
        ("not found", "manifest unknown", "404"),
        "The image or tag does not exist in the registry (typo or tag never pushed).",
        [
            "Verify the image name and tag; check the registry for available tags.",
            "Check the CI pipeline actually pushed this tag.",
        ],
    ),
    (
        ("unauthorized", "authentication required", "denied", "403", "forbidden"),
        "The registry rejected the pull: it's private and credentials are missing or wrong.",
        [
            "Check the pod's imagePullSecrets (or its ServiceAccount's).",
            "Verify the pull secret's credentials have access to this repository.",
        ],
    ),
    (
        ("no such host", "i/o timeout", "connection refused", "dial tcp", "tls"),
        "The node can't reach the registry (DNS, network policy, proxy or TLS issue).",
        ["Check node egress/DNS to the registry host and any proxy or firewall rules."],
    ),
]


def image_pull(ctx: _ContainerCtx) -> Finding | None:
    reason = ctx.waiting.get("reason")
    if reason not in _IMAGE_REASONS:
        return None
    image = ctx.spec.get("image") or ctx.status.get("image")
    messages = [ctx.waiting.get("message", ""), *_event_messages(ctx.events, "Failed")]
    if reason == "InvalidImageName":
        cause, steps = (
            "The image reference is malformed.",
            ["Fix the image field: registry/repository:tag, lowercase repository."],
        )
    else:
        text = " ".join(messages).lower()
        cause, steps = next(
            ((c, s) for needles, c, s in _IMAGE_CAUSES if any(n in text for n in needles)),
            (
                "The image could not be pulled; see the event messages for the exact error.",
                ["Verify the image reference and registry access."],
            ),
        )
    return Finding(
        pod=ctx.pod_name,
        container=ctx.name,
        problem=reason,
        severity="critical",
        probable_cause=cause,
        suggested_next_steps=steps,
        evidence={"image": image, "messages": [m for m in messages if m][-3:]},
    )


def config_error(ctx: _ContainerCtx) -> Finding | None:
    if ctx.waiting.get("reason") != "CreateContainerConfigError":
        return None
    message = ctx.waiting.get("message", "")
    return Finding(
        pod=ctx.pod_name,
        container=ctx.name,
        problem="CreateContainerConfigError",
        severity="critical",
        probable_cause=(
            "The container references a Secret or ConfigMap (or a key in one) that doesn't "
            "exist in the namespace, so Kubernetes can't build its environment."
        ),
        suggested_next_steps=[
            "Check the env/envFrom references in k8s_describe against the message.",
            "Ask an operator to create the missing object; this server never reads Secrets.",
        ],
        evidence={"message": message},
    )


ContainerRule = Callable[[_ContainerCtx], Finding | None]
CONTAINER_RULES: tuple[ContainerRule, ...] = (crash_loop, oom_killed, image_pull, config_error)


# --------------------------------------------------------------------------- #
# Pod rules
# --------------------------------------------------------------------------- #

_SCHEDULING_CAUSES: list[tuple[re.Pattern[str], str, str]] = [
    (
        re.compile(r"insufficient ([\w/-]+(?:\.[\w/-]+)*)", re.IGNORECASE),
        "No node has enough free {0} for the pod's requests.",
        "Lower the pod's resource requests or add/scale nodes with more capacity.",
    ),
    (
        re.compile(r"untolerated taint|had taint", re.IGNORECASE),
        "Available nodes have taints the pod doesn't tolerate.",
        "Add the matching toleration, or schedule onto untainted nodes.",
    ),
    (
        re.compile(r"didn't match pod's node affinity|node selector", re.IGNORECASE),
        "No node matches the pod's nodeSelector / node affinity.",
        "Check the node labels against the pod's nodeSelector/affinity.",
    ),
    (
        re.compile(r"persistentvolumeclaim|unbound", re.IGNORECASE),
        "A PersistentVolumeClaim the pod uses is missing or not bound.",
        "Check the PVC exists and its StorageClass can provision a volume.",
    ),
    (
        re.compile(r"too many pods", re.IGNORECASE),
        "Nodes have reached their maximum pod count.",
        "Add nodes or reduce pods per node.",
    ),
]


def _requests(pod: Pod) -> dict[str, dict[str, str]]:
    return {
        c["name"]: (c.get("resources") or {}).get("requests") or {}
        for c in pod.get("spec", {}).get("containers", [])
    }


def unschedulable(pod: Pod, events: list[Event]) -> Finding | None:
    status = pod.get("status", {})
    if status.get("phase") != "Pending":
        return None
    condition = next(
        (
            c
            for c in status.get("conditions") or []
            if c.get("type") == "PodScheduled" and c.get("status") == "False"
        ),
        None,
    )
    if condition is None:
        return None
    messages = [condition.get("message", ""), *_event_messages(events, "FailedScheduling")]
    text = " ".join(messages)

    causes, steps = [], []
    for pattern, cause, step in _SCHEDULING_CAUSES:
        match = pattern.search(text)
        if match:
            causes.append(cause.format(*match.groups()))
            steps.append(step)
    if not causes:
        causes = ["The scheduler can't place the pod; see the scheduler message."]
        steps = ["Read the FailedScheduling event message in k8s_describe."]

    return Finding(
        pod=pod["metadata"]["name"],
        problem="Pending (Unschedulable)",
        severity="critical",
        probable_cause=" ".join(causes),
        suggested_next_steps=steps,
        evidence={
            "scheduler_message": next((m for m in reversed(messages) if m), None),
            "resource_requests": _requests(pod),
        },
    )


PodRule = Callable[[Pod, list[Event]], Finding | None]
POD_RULES: tuple[PodRule, ...] = (unschedulable,)


def diagnose_pod(pod: Pod, events: list[Event]) -> list[Finding]:
    """Run every rule against a pod. `events` must be this pod's events."""
    findings = [f for rule in POD_RULES if (f := rule(pod, events))]
    spec = pod.get("spec", {})
    status = pod.get("status", {})
    specs = {c["name"]: c for c in spec.get("initContainers", []) + spec.get("containers", [])}
    for cs in status.get("initContainerStatuses", []) + status.get("containerStatuses", []):
        ctx = _ContainerCtx(pod, cs["name"], cs, specs.get(cs["name"], {}), events)
        findings.extend(f for rule in CONTAINER_RULES if (f := rule(ctx)))
    return findings
