# Deploying the reference gateway

## Lab (no confidential hardware)

```bash
# from repo root
docker compose -f deploy/docker-compose.yml up --build
curl -s localhost:8080/health
```

Uses the in-process mock provider by default. For real keys, set
`SOVEREIGN_USE_MOCK_PROVIDER=false` and the provider env vars in
`docker-compose.yml` / `.env`.

## Confidential VM (SEV-SNP)

This directory shows the shape of a confidential-VM deployment. It is a
reference, not a turnkey cloud script — the environment-specific parts are
marked `TODO` in `startup-script.sh`.

## The shape

```
      client ──TLS──►  L4 (TCP passthrough) load balancer  ──encrypted TCP──►  Confidential VM
                        (never terminates TLS, no key)                          ├─ nginx : terminates TLS here, inside the enclave
                                                                                └─ gateway app : 8080 (internal only)
```

Two properties make this sovereign rather than merely encrypted-in-transit:

1. **TLS terminates inside the enclave.** The load balancer is Layer-4
   (TCP passthrough): it forwards encrypted bytes and never holds the TLS key
   or sees plaintext. Decryption happens in `nginx` inside the SEV-SNP VM, so
   plaintext exists only in memory the operator cannot read. If you put an L7
   (HTTPS) load balancer in front, it terminates TLS and sees plaintext —
   that defeats the design.

2. **The host is an SEV-SNP Confidential VM.** Memory and CPU-register state are
   encrypted with a per-VM key the hypervisor cannot read, and the workload can
   prove it (the `/v1/attestation` endpoint).

## Steps

1. Build and push the image:
   ```
   docker build -f deploy/Dockerfile -t <your-registry>/sovereign-inference:latest .
   docker push <your-registry>/sovereign-inference:latest
   ```
2. Create a **Confidential VM with SEV-SNP** (see the header of
   `startup-script.sh` for a Google Cloud example; other clouds have equivalent
   SEV-SNP options). Attach `startup-script.sh` and set `IMAGE_NAME`.
3. Put a **Layer-4 (TCP) passthrough** load balancer in front, forwarding 443
   and 80. Do **not** use an HTTPS/L7 load balancer.
4. Provide the model endpoint via `SOVEREIGN_MODEL_BASE_URL` (and
   `SOVEREIGN_MODEL_API_KEY` if needed).
5. Provide TLS material — but read `docs/design-key-custody.md` first: the
   convenient path (managed secret store) leaves the private key readable by the
   cloud operator. The sovereign target is an enclave-held key.

## Verify it worked

```
# liveness
curl https://<host>/health

# attestation — then verify the evidence offline (see attestation/snp-verifier/README.md)
curl "https://<host>/v1/attestation?nonce=$(head -c 32 /dev/urandom | xxd -p -c 64)"
```
