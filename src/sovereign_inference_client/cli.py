"""``verify-attestation`` — command-line customer-side attestation check."""

from __future__ import annotations

import argparse
import json
import sys

from sovereign_inference_client.verify import verify_gateway


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="verify-attestation",
        description="Independently verify a sovereign-inference gateway's SEV-SNP attestation.",
    )
    parser.add_argument("gateway", help="Gateway base URL, e.g. https://gateway.example")
    parser.add_argument("--nonce", default=None, help="Override the random freshness nonce.")
    parser.add_argument(
        "--no-offline", action="store_true",
        help="Skip the go-sev-guest offline chain re-verification.",
    )
    parser.add_argument(
        "--require-offline", action="store_true",
        help="Fail unless the offline chain check actually ran and passed.",
    )
    parser.add_argument("--json", action="store_true", help="Emit the full result as JSON.")
    args = parser.parse_args(argv)

    try:
        result = verify_gateway(args.gateway, nonce=args.nonce, run_offline=not args.no_offline)
    except Exception as exc:  # network / HTTP / decode
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(result.to_dict(), indent=2))
    else:
        print(f"gateway:            {result.gateway_url}")
        print(f"service verified:   {result.service_claimed_verified}")
        print(f"nonce bound:        {result.nonce_bound}")
        print(f"evidence well-formed:{result.structure_ok}  {result.structure_detail}")
        if result.offline_ran:
            print(f"offline AMD check:  {result.offline_ok}  ({result.offline_detail})")
        else:
            print(f"offline AMD check:  skipped ({result.offline_detail or 'not run'})")
        print(f"TRUSTWORTHY:        {result.trustworthy}")

    ok = result.trustworthy and (result.offline_ran and result.offline_ok or not args.require_offline)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
