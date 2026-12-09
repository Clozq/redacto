# One command checks every layer: `make check`. Run from the repo root.
.PHONY: check rust python integrations bench-smoke bench-stream bench-batch bench bench-compare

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

# Framework version matrix (F06/F07 T5): the oldest supported FastAPI, Django and DRF on top of
# the dev environment. `make python` already runs the same tests on the newest (locked) versions.
integrations:
	uv run --no-sync --with 'fastapi==0.110.*' --with 'httpx<0.28' pytest -q tests/python/test_fastapi.py
	uv run --no-sync --with 'django==4.2.*' --with 'djangorestframework==3.15.*' pytest -q tests/python/test_django.py
	uv run --no-sync --with 'polars==1.0.*' --with 'pandas==2.0.*' --with 'numpy<2' pytest -q tests/python/test_dataframes.py
	PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 uv run --no-sync --with 'langchain-core==0.3.0' pytest -q tests/python/test_langchain.py
	PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 uv run --no-sync --with 'llama-index-core==0.11.0' pytest -q tests/python/test_llamaindex.py

# Release-build throughput smoke test (F02 target: >= 200 MB/s single thread).
bench-smoke:
	cargo test --release -p redacto-core --test throughput -- --ignored --nocapture

# Streaming (F08): 1 GiB generated log through redact_file on a release build; peak memory and
# file throughput vs in-memory. Leaves a release build installed in the dev environment.
bench-stream:
	uv run --no-sync maturin develop --uv --release --quiet
	uv run --no-sync python bench/stream.py

# Batch (F10): 100k short strings, redact_batch on 4 threads vs a Python loop (>= 3x, identical).
bench-batch:
	uv run --no-sync maturin develop --uv --release --quiet
	uv run --no-sync python bench/batch.py

# Benchmark (F11): seeded synthetic corpus (20k docs), per-entity accuracy and MB/s, gated against
# the committed results (corpus hash, strict P/R >= 0.98, speed, the committed comparison).
# Redacto only and offline. `make bench-compare` reruns redacto, Presidio regex-only (blank spaCy
# tokenizer, no model) and scrubadub and rewrites bench/results/latest.json: every published number.
BENCH_BASELINES = --with 'presidio-analyzer==2.2.*' --with 'spacy==3.8.*' --with 'scrubadub==2.0.*'

bench:
	uv run --no-sync maturin develop --uv --release --quiet
	uv run --no-sync python bench/run.py --tools redacto --out target/bench/run.json
	uv run --no-sync python bench/gate.py --committed bench/results/latest.json --run target/bench/run.json

bench-compare:
	uv run --no-sync maturin develop --uv --release --quiet
	uv run --no-sync $(BENCH_BASELINES) python bench/run.py --tools redacto,presidio,scrubadub --out bench/results/latest.json
