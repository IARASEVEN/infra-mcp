.DEFAULT_GOAL := help
.PHONY: help install lint fmt test test-integration run inspector \
        cluster-up cluster-down demo-broken demo-reset demo-status

KIND_CLUSTER := infra-mcp
KUBE_CONTEXT := kind-$(KIND_CLUSTER)
DEV_CONFIG   := dev/config.kind.yaml
KUBECTL      := kubectl --context $(KUBE_CONTEXT)

help: ## Show available targets
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  %-18s %s\n", $$1, $$2}'

## --- Development -----------------------------------------------------------

install: ## Install dependencies (incl. dev) into .venv
	uv sync

lint: ## Lint and check formatting
	uv run ruff check .
	uv run ruff format --check .

fmt: ## Auto-format and apply safe lint fixes
	uv run ruff format .
	uv run ruff check --fix .

test: ## Run unit tests (no cluster needed)
	uv run pytest

test-integration: ## Run integration tests against the kind cluster (make cluster-up demo-broken)
	uv run pytest -m integration

run: ## Run the MCP server on stdio against the kind cluster
	INFRA_MCP_CONFIG=$(DEV_CONFIG) uv run infra-mcp

inspector: ## Open the MCP Inspector against the server (kind config)
	npx -y @modelcontextprotocol/inspector -e INFRA_MCP_CONFIG=$(DEV_CONFIG) uv run infra-mcp

## --- Local cluster ---------------------------------------------------------

cluster-up: ## Create the kind cluster (idempotent)
	@kind get clusters 2>/dev/null | grep -qx $(KIND_CLUSTER) \
		|| kind create cluster --config dev/kind/kind-config.yaml --wait 120s
	@$(KUBECTL) cluster-info

cluster-down: ## Delete the kind cluster
	kind delete cluster --name $(KIND_CLUSTER)

demo-broken: ## Deploy the intentionally broken workloads into namespace 'demo'
	$(KUBECTL) apply -f dev/kind/demo/
	@echo "Give it ~1 min for the failures to show up, then: make demo-status"

demo-status: ## Show what's running in 'demo'
	$(KUBECTL) -n demo get deploy,pods

demo-reset: ## Remove the demo namespace
	$(KUBECTL) delete namespace demo --ignore-not-found
