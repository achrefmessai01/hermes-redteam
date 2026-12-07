PY ?= python

.PHONY: help install demo check test lint format serve run docker-build docker-run clean

help:
	@echo "Hermes Redteam"
	@echo "  make install       install the package with dev dependencies"
	@echo "  make demo          offline baseline-vs-hardened run"
	@echo "  make check         deterministic CI gate"
	@echo "  make test          run the test suite"
	@echo "  make lint          ruff check"
	@echo "  make format        ruff format"
	@echo "  make serve         dashboard on http://127.0.0.1:8000"
	@echo "  make run           run the core suite against both scripted targets"
	@echo "  make docker-build  build the dashboard image"
	@echo "  make docker-run    run the dashboard container"
	@echo "  make clean         remove caches and generated reports"

install:
	$(PY) -m pip install -e ".[dev]"

demo:
	$(PY) -m hermes_redteam demo

check:
	$(PY) -m hermes_redteam check

test:
	$(PY) -m pytest

lint:
	$(PY) -m ruff check .

format:
	$(PY) -m ruff format .

serve:
	$(PY) -m hermes_redteam serve --port 8000

run:
	$(PY) -m hermes_redteam run --targets scripted:baseline,scripted:hardened --suite core --verbose

docker-build:
	docker build -t hermes-redteam:local .

docker-run:
	docker run --rm -p 8000:8000 --name hermes-redteam hermes-redteam:local

clean:
	$(PY) -c "import shutil, pathlib; [shutil.rmtree(p, ignore_errors=True) for p in pathlib.Path('.').rglob('__pycache__')]"
	$(PY) -c "import shutil; [shutil.rmtree(p, ignore_errors=True) for p in ('.pytest_cache', '.ruff_cache', '.coverage', 'htmlcov', 'build', 'dist')]"
	$(PY) -c "import shutil; shutil.rmtree('reports', ignore_errors=True)"
	$(PY) -c "import shutil, pathlib; [shutil.rmtree(p, ignore_errors=True) for p in pathlib.Path('.').glob('*.egg-info')]"
