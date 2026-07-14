# Single image: nginx (TLS terminator, inside the enclave) + the FastAPI app +
# the compiled SEV-SNP verifier. nginx owns 443/80; the app listens on 8080,
# reachable only via nginx (never bound on the host).

# --- build the SEV-SNP verifier ---
FROM golang:1.24 AS verifier
WORKDIR /src
COPY attestation/snp-verifier/go.mod ./
RUN go mod download || true
COPY attestation/snp-verifier/ ./
RUN CGO_ENABLED=0 go build -o /snp-verifier .

# --- runtime ---
FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends nginx \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY pyproject.toml README.md ./
COPY src/ ./src/
RUN pip install --no-cache-dir .

COPY --from=verifier /snp-verifier /usr/local/bin/snp-verifier
COPY deploy/nginx.conf /etc/nginx/nginx.conf
COPY deploy/entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

ENV SOVEREIGN_SNP_VERIFIER_PATH=/usr/local/bin/snp-verifier
EXPOSE 80 443
ENTRYPOINT ["/entrypoint.sh"]
