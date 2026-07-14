#!/usr/bin/env bash
# Startup script for a confidential VM host (AMD SEV-SNP). Genericized reference:
# it shows the shape of a confidential-VM boot that runs the gateway container
# with the SEV-SNP guest device passed through. Everything environment-specific
# is marked TODO — wire it to your own image registry, cert source, and secret
# handling before use. This is a starting point, not a turnkey deploy.
#
# The VM itself must be created as a Confidential VM with SEV-SNP enabled, e.g.
# on Google Cloud:
#   gcloud compute instances create sovereign-gw \
#     --confidential-compute-type=SEV_SNP \
#     --machine-type=n2d-standard-4 --image-family=... --image-project=...
# behind a Layer-4 (TCP passthrough) load balancer, so the LB never terminates
# TLS. (Equivalent SEV-SNP CVM options exist on other clouds.)
set -euo pipefail

CONTAINER_NAME="sovereign-gateway"
IMAGE_NAME="TODO-your-registry/sovereign-inference:latest"   # TODO: your image
CERT_DIR="/etc/sovereign-certs"

echo "=== sovereign-inference gateway startup $(date) ==="

# --- SEV-SNP guest device: required for the attestation verifier ---
# The container needs /dev/sev-guest to collect a hardware report. If it is
# missing, the host was not booted as an SEV-SNP CVM — fail loudly.
if [[ ! -e /dev/sev-guest ]]; then
  echo "FATAL: /dev/sev-guest not present — is this an SEV-SNP Confidential VM?" >&2
  exit 1
fi

# --- TLS material ---
# TODO: provide the TLS cert + key at ${CERT_DIR}/{fullchain,privkey}.pem.
#
# IMPORTANT (docs/design-key-custody.md): a convenience deployment fetches these
# from the cloud's managed secret store — which means the cloud operator can
# read the private key, breaking the operator-blindness of everything else. In
# a fully sovereign design the private key is generated INSIDE this enclave and
# never leaves it. This reference marks that as the target; wire your chosen
# key-custody path here.
mkdir -p "${CERT_DIR}"
if [[ ! -f "${CERT_DIR}/privkey.pem" ]]; then
  echo "WARN: no TLS key at ${CERT_DIR} — see docs/design-key-custody.md" >&2
fi

# --- run the gateway container with the SEV-SNP device passed through ---
# TODO: authenticate to your registry / pull policy as needed.
docker run -d \
  --name "${CONTAINER_NAME}" \
  --restart unless-stopped \
  --device /dev/sev-guest \
  -v "${CERT_DIR}:/etc/sovereign-certs:ro" \
  -e "SOVEREIGN_MODEL_BASE_URL=${SOVEREIGN_MODEL_BASE_URL:-}" \
  -p 443:443 \
  -p 80:80 \
  "${IMAGE_NAME}"

sleep 5
if ! docker inspect --format='{{.State.Running}}' "${CONTAINER_NAME}" 2>/dev/null | grep -q true; then
  echo "FATAL: container exited — check: docker logs ${CONTAINER_NAME}" >&2
  exit 1
fi

echo "=== startup complete $(date) ==="
