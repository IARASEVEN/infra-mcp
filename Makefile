.DEFAULT_GOAL := help
.PHONY: help install lint fmt test inspector

help: ## Show available targets
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  %-18s %s\n", $$1, $$2}'

install: ## Install dependencies (incl. dev) into .venv
	uv sync

lint: ## Lint and check formatting
	uv run ruff check .
	uv run ruff format --check .

fmt: ## Auto-format and apply safe lint fixes
	uv run ruff format .
	uv run ruff check --fix .

test: ## Run unit tests
	uv run pytest

inspector: ## Open the MCP Inspector against this server
	uv run mcp dev src/infra_mcp/server.py
