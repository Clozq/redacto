# One command checks every layer: `make check`. Run from the repo root.
.PHONY: check rust python bench-smoke

check: rust python

rust:
	cargo fmt --all --check
	cargo clippy --workspace --all-targets -- -D warnings
	cargo test --workspace --exclude redacto-python --quiet

python:
	uv sync --quiet --no-install-project
	uv run --no-sync maturin develop --uv --quiet
	uv run --no-sync ruff check .
	uv run --no-sync ruff format --check .
	uv run --no-sync mypy
	uv run --no-sync pytest -q

# Release-build throughput smoke test (F02 target: >= 200 MB/s single thread).
bench-smoke:
	cargo test --release -p redacto-core --test throughput -- --ignored --nocapture
