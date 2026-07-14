# snp-verifier

A standalone AMD SEV-SNP attestation verifier. It runs **on** the Confidential
VM, collects a nonce-bound hardware report, verifies the AMD certificate chain
(VCEK → ASK → ARK) locally, and prints an evidence bundle that **you can
re-verify offline** — so you never have to trust the gateway's word.

## Build

```
go build -o snp-verifier .
```

Requires access to `/dev/sev-guest` (run as root inside the CVM). It uses only
[`github.com/google/go-sev-guest`](https://github.com/google/go-sev-guest).

## Run

```
./snp-verifier --nonce "$(head -c 32 /dev/urandom | xxd -p -c 64)"
```

On success it prints one JSON object to stdout and exits 0:

```json
{
  "verified": true,
  "report_data_hex": "….",
  "measurement_hex": "….",
  "chip_id_hex": "….",
  "current_tcb": …,
  "policy": …,
  "evidence": {
    "attestation_proto_b64": "….",
    "report_b64": "….",
    "cert_chain_pem": "-----BEGIN CERTIFICATE----- …"
  }
}
```

On any failure it prints `{"verified": false, "error": "…"}` to stderr and
exits 1. It never prints `verified: true` unless the full AMD chain was built
and every check passed.

## Verify the evidence yourself (offline, third-party)

The `evidence.attestation_proto_b64` field is a serialized attestation you can
re-check against AMD's root — without trusting this tool or the server that
produced it — using the reference checker from the same library:

```
go install github.com/google/go-sev-guest/tools/check@latest

echo "<attestation_proto_b64>" | base64 -d > att.bin
check -in att.bin -inform proto
echo "exit: $?"     # 0 == the AMD signature chain and report_data verify
```

`check` embeds AMD's root key (ARK) itself, so a `0` exit means the report was
signed by a genuine AMD SEV-SNP chip and carries the `report_data` you expect —
confirm the report's `report_data` begins with your nonce (hex) to bind
freshness.

## Scope, honestly

This proves the workload runs on genuine AMD SEV-SNP encrypted-compute
hardware, bound to your nonce. It **does not** pin the launch measurement, so it
does not by itself prove that the *exact published code* is what runs inside the
enclave — that is workload identity, a further layer discussed in
`../../docs/threat-model.md`. Keeping the measurement unpinned also keeps the
proof chip-rooted and portable across SEV-SNP hosts.
