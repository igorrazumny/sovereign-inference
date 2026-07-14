# Contributing

This is a reference implementation — a worked example meant to be read, adapted,
and argued with. Small, focused changes with tests are welcome.

## Setup

```
make setup          # venv + editable install with dev extras
```

## Checks

```
make lint           # ruff
make typecheck      # mypy (src)
make test           # pytest
make all            # lint + typecheck + test
```

The Python suite runs against the in-process mock provider, so it needs no
network and no model endpoint. The Go verifier has its own unit tests:

```
cd attestation/snp-verifier && go test ./...
```

CI (`.github/workflows/ci.yml`) runs all of the above on every push and pull
request. Keep it green.

## Conventions

- Fail loud. A silently-swapped model, a hollow debate answer, or a "verified"
  attestation that did not actually verify are the bugs this project exists to
  avoid — prefer a clear error over a plausible-looking default.
- Stubs are honest. The documented designs (`docs/design-*.md`) have typed
  interfaces in `keycustody.py` that raise `NotImplementedError`; do not fake an
  implementation to make a diagram look finished.
