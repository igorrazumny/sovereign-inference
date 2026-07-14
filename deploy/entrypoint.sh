#!/usr/bin/env bash
# Start the app (uvicorn on 8080, internal) and nginx (TLS terminator on 443).
set -euo pipefail

# The TLS cert + key must be present before nginx starts. See
# docs/design-key-custody.md: in a fully sovereign design these are generated
# and held inside this enclave, not fetched from an operator-readable store.
if [[ ! -f /etc/sovereign-certs/fullchain.pem || ! -f /etc/sovereign-certs/privkey.pem ]]; then
  echo "FATAL: TLS cert/key not found under /etc/sovereign-certs" >&2
  exit 1
fi

# Fail fast on a bad nginx config rather than starting half a stack.
nginx -t

# App first (nginx proxies to it); then nginx in the foreground.
uvicorn sovereign_inference_gateway.app:app --host 127.0.0.1 --port 8080 &
exec nginx -g 'daemon off;'
