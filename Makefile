.PHONY: dev format lint test audit shellcheck check

dev:
	uv sync

format:
	uv run ruff check --select I --fix .
	uv run ruff format .

lint:
	uv run ruff check .
	uv run ruff format --check .
	uv run ty check .

test:
	uv run pytest ./test

audit:
	uv run bandit -r -c pyproject.toml homekit_thread_debugger test

shellcheck:
	@if command -v shellcheck >/dev/null 2>&1; then \
		shellcheck debugger.sh generate_report.sh; \
	else \
		bash -n debugger.sh generate_report.sh; \
	fi

check: lint audit shellcheck test
