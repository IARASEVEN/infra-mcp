# infra-mcp

An [MCP](https://modelcontextprotocol.io) server that lets AI agents (Claude Desktop, Claude Code,
any MCP client) **inspect and troubleshoot infrastructure safely**. It's read-only by default,
restricted to allowlisted scope, audited, and never returns secrets.

> **Status: phase 1 (Kubernetes, read-only) is complete** and validated end-to-end from the
> MCP Inspector, Claude Desktop and Claude Code. **The following phases (AWS, Terraform,
> guarded Kubernetes writes) are on hold**; see the [roadmap](#roadmap).

```text
You:    Something's wrong in the demo namespace, what's going on?
Claude: (calls k8s_diagnose) 5 of 6 pods have problems:
        • crashloop: exits with code 1 at startup. Its log says "DATABASE_URL not set".
        • oom: OOMKilled, it exceeds its 32Mi memory limit.
        • bad-image: tag nginx:1.27-does-not-exist doesn't exist in the registry.
        • pending: requests 64 CPUs; no node has enough free cpu.
        • config-error: references Secret "db-credentials", which doesn't exist.
```

## Tools

| Tool | What it does |
|---|---|
| `k8s_status` | Namespace overview: deployments (ready/desired) and pods (phase, readiness, restarts, kubectl-style reason). |
| `k8s_logs` | Tail of a container's logs, current or previous instance. Secrets are masked. |
| `k8s_describe` | Spec, status and recent events of one object (pod, deployment, replicaset, statefulset, daemonset, service, job). Literal env values are masked; Secrets and ConfigMaps are never readable. |
| `k8s_diagnose` | Detects **CrashLoopBackOff** (with exit-code interpretation and crash logs), **OOMKilled**, **ImagePullBackOff/ErrImagePull**, **CreateContainerConfigError** and **unschedulable Pending** pods. Returns the probable cause, the evidence behind it and next steps. |

All tools carry the MCP `readOnlyHint` annotation.

<details>
<summary>Real <code>k8s_diagnose</code> finding from the demo cluster</summary>

```json
{
  "pod": "crashloop-65f5c868db-6whp8",
  "container": "api",
  "problem": "CrashLoopBackOff",
  "severity": "critical",
  "probable_cause": "Application error at startup (exit code 1): typically missing or invalid configuration, or a dependency (database, API) that isn't reachable.",
  "suggested_next_steps": [
    "Read the crash output in evidence.crash_logs (k8s_logs for more lines).",
    "Check the env vars and config the app expects (k8s_describe on the pod)."
  ],
  "evidence": {
    "container_state": "terminated",
    "restart_count": 6,
    "last_exit_code": 1,
    "last_termination_reason": "Error",
    "crash_logs": "starting api v1.4.2\nconnecting to postgres://***:***@db:5432/app\nERROR: DATABASE_URL not set\n"
  }
}
```

Note the database password the app logged has been masked before it reached the agent.
</details>

## Quickstart (local demo with kind)

Requirements: [uv](https://docs.astral.sh/uv/), Docker, [kind](https://kind.sigs.k8s.io/) and kubectl.

```bash
make install        # Python 3.12 venv + dependencies (uv)
make cluster-up     # kind cluster "infra-mcp" (context kind-infra-mcp)
make demo-broken    # namespace "demo": 1 healthy + 5 intentionally broken deployments
make demo-status    # wait ~1 min until the failures show up
make inspector      # optional: try the tools in the MCP Inspector UI
```

### Use it from Claude Desktop

Add this to `~/Library/Application Support/Claude/claude_desktop_config.json` (see
[`examples/claude_desktop_config.json`](examples/claude_desktop_config.json)), then restart Claude Desktop:

```json
{
  "mcpServers": {
    "infra-mcp": {
      "command": "/opt/homebrew/bin/uv",
      "args": ["--directory", "/absolute/path/to/infra-mcp", "run", "infra-mcp"],
      "env": { "INFRA_MCP_CONFIG": "/absolute/path/to/infra-mcp/dev/config.kind.yaml" }
    }
  }
}
```

Use absolute paths (`which uv`), because Claude Desktop doesn't inherit your shell's `PATH`.

With Claude Code: `claude mcp add infra-mcp -e INFRA_MCP_CONFIG=$PWD/dev/config.kind.yaml -- uv --directory $PWD run infra-mcp`

## Configuration

The server refuses to start without a valid config (`INFRA_MCP_CONFIG=/path/to/config.yaml`).
Anything not listed in it is denied. See [`config.example.yaml`](config.example.yaml):

```yaml
kubernetes:
  context: kind-infra-mcp        # pinned: your current kubectl context is ignored
  allowed_namespaces: [demo]     # explicit allowlist, no wildcards
audit:
  log_path: ./audit.log          # JSON Lines, one record per tool call
limits:
  max_log_lines: 500             # cap for k8s_logs
  max_items: 100                 # cap for list results
```

Unknown keys are rejected, so a typo in a security setting fails loudly instead of being ignored.

## Security model

Every request goes through several independent layers. A single failure doesn't expose anything.

| Layer | Control |
|---|---|
| **Scope** | The kube context is pinned in config and isn't a tool argument, so the agent can't switch clusters. The namespace allowlist is checked *before* any API call. |
| **Capability** | There is no write code path in phase 1. The backend adapter (`K8sReader`) only has read methods. |
| **Data** | Secrets and ConfigMaps can't be described. Literal env values are masked by position. Logs, command args, annotations and events go through redaction (PEM keys, URL credentials, bearer/JWT, AWS/GitHub/Slack tokens, `password=…`-style pairs). `last-applied-configuration` is dropped. |
| **Input** | Object names are validated (RFC 1123) and sizes are capped (log lines, log bytes, list items). |
| **Errors** | Errors are structured JSON (`code`, `message`, `hint`) so the agent can recover. Unexpected exceptions reach the client only as a generic message, and connection errors never leak hostnames. |
| **Audit** | One JSON line per call: tool, redacted args, `ok` / `denied` / `error`, duration and a result *summary* (never the content). The file is `0600` and is opened at startup, so an unwritable path stops the server. |
| **RBAC** | Defence in depth: [`examples/rbac-readonly.yaml`](examples/rbac-readonly.yaml) is a namespaced, read-only Role without Secrets or ConfigMaps. With it, the API server enforces the same policy even if a guardrail had a bug. |

Example audit record:

```json
{"ts":"2026-12-17T03:30:12+00:00","tool":"k8s_status","args":{"namespace":"kube-system"},"duration_ms":0.1,"status":"denied","error":{"code":"NAMESPACE_NOT_ALLOWED","message":"Namespace 'kube-system' is not in the allowlist.","hint":"Allowed namespaces: demo."}}
```

## Architecture

```mermaid
flowchart LR
    Agent["AI agent<br/>(Claude Desktop / Code)"] -- "MCP over stdio" --> Server

    subgraph Server["infra-mcp process"]
        direction LR
        Reg["server.py<br/>tool registration"] --> Audit["audit.py<br/>@audited"]
        Audit --> Tools["tools/k8s.py<br/>K8sTools"]
        Tools --> Guard["guardrails.py<br/>allowlists, limits"]
        Tools --> Rules["k8s_diagnose_rules.py<br/>pure rules"]
        Tools --> Redact["redaction.py"]
        Tools --> Reader["k8s_client.py<br/>K8sReader (read-only)"]
        Config["config.py<br/>frozen, validated"] -.-> Guard
        Config -.-> Reader
    end

    Reader -- "pinned context" --> K8s[("Kubernetes API")]
    Audit --> Log[("audit.log<br/>JSON Lines")]
```

Each call follows the same path: **audit wrapper → guardrails → backend adapter → shape and redact
output → audit record**. stdout is reserved for the MCP protocol; logs go to stderr.

## Design decisions

- **Ports and adapters.** Tools depend on a small `K8sReader` protocol, not on the
  Kubernetes client. Unit tests use an in-memory fake (no cluster, no mocking library), and
  backend concerns (timeouts, serialization, error translation) live in one adapter.
- **The diagnosis is a rule engine of pure functions.** Each rule takes a pod and its events and
  returns a finding *with its evidence*, so the reasoning can be checked. Rules are trivial to add
  and to test.
- **Fail closed.** No default config, no wildcards, strict schema, and the server won't start if
  it can't audit.
- **LLM-shaped output.** Compact JSON with only the fields that matter, kubectl-style reasons, size
  caps, and `hint`s in errors so the agent can correct itself instead of guessing.
- **Verified against a real cluster, not just fixtures.** Running against kind surfaced two
  behaviours the fixtures had missed, and both became regression tests. First, a crash-looping
  container can stay `terminated` (STATUS `Error`) during back-off instead of
  `waiting: CrashLoopBackOff`. Second, the kubelet answers **200 OK** with
  `unable to retrieve container logs…` as if it were log content.

## Development

```bash
make lint              # ruff (incl. bandit security rules) + format check
make test              # unit tests, no cluster needed
make test-integration  # end-to-end: a real MCP client spawns the server over stdio,
                       # against the kind cluster with the broken workloads
make help              # all targets
```

```text
src/infra_mcp/
  server.py                    # wiring only
  config.py                    # config schema and loading
  guardrails.py                # allowlists and limits (pure)
  audit.py                     # JSON Lines audit decorator
  errors.py                    # structured errors
  redaction.py                 # secret masking
  tools/k8s.py                 # K8s tools + MCP registration
  tools/k8s_client.py          # read-only Kubernetes adapter
  tools/k8s_diagnose_rules.py  # diagnosis rules
dev/kind/                      # local cluster + intentionally broken workloads
tests/unit/  tests/integration/
```

## Roadmap

Phase 1 is done. Phases 2–5 are **on hold**: nothing below it is in progress.

1. ~~**Kubernetes read-only:** status, logs, describe, diagnose~~ ✅ complete, validated
   end-to-end with the MCP Inspector, Claude Desktop and Claude Code.
2. **AWS read-only:** inventory (EC2, S3, RDS), security audit (public buckets, `0.0.0.0/0`
   security groups, IAM users without MFA), cost summary. Region and account allowlists.
3. **Terraform:** `tf_plan` → human approval via MCP elicitation → `tf_apply(plan_id)`, plus
   checkov scan before apply, drift check and destroy. All infrastructure creation goes through
   Terraform.
4. **Guarded Kubernetes writes** (opt-in via `INFRA_MCP_ALLOW_WRITE=true`): scale, rollout undo,
   apply with a server-side dry-run first.
5. CI (GitHub Actions) and a demo GIF.

## License

MIT
