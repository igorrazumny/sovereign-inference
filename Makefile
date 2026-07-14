.PHONY: setup lint typecheck test run build-verifier docker-build all

VENV ?= .venv
PY := $(VENV)/bin/python

setup:
	python3 -m venv $(VENV)
	$(PY) -m pip install --upgrade pip
	$(PY) -m pip install -e ".[dev]"

lint:
	$(VENV)/bin/ruff check src tests

typecheck:
	$(VENV)/bin/mypy src

test:
	$(VENV)/bin/pytest

# Run the gateway locally against the in-process mock provider (no endpoint needed).
run:
	SOVEREIGN_USE_MOCK_PROVIDER=true $(VENV)/bin/uvicorn sovereign_inference_gateway.app:app --port 8080

# Build the standalone SEV-SNP attestation verifier.
build-verifier:
	cd attestation/snp-verifier && go build -o snp-verifier .

docker-build:
	docker build -f deploy/Dockerfile -t sovereign-inference:local .

all: lint typecheck test
