"""broken0bject command-line interface.

Usage:
    python -m broken0bject --spec examples/demo-openapi.yaml \\
        --base-url http://127.0.0.1:5000 \\
        --user-a-token broken0bject-alice-token \\
        --user-b-token broken0bject-bob-token \\
        --out report.md

Phase 1 safety: localhost targets only, read-only GETs by default.
"""
from __future__ import annotations

import argparse
import sys

import requests

from .classifier import classify
from .models import Finding
from .parsers import parse_spec
from .replay import READ_ONLY_METHODS, curl_command, is_localhost, replay_endpoint
from .reporter import write_reports


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="broken0bject",
        description="broken0bject — BOLA Replay Harness. Replay User A's API "
                    "requests as User B and flag broken access control. "
                    "Lab-only, localhost only, read-only by default.",
    )
    parser.add_argument("--spec", required=True,
                        help="OpenAPI .yaml/.yml/.json, Burp .xml, or .har file")
    parser.add_argument("--base-url", required=True,
                        help="Base URL of the lab target, e.g. http://127.0.0.1:5000")
    parser.add_argument("--user-a-token", required=True, help="Bearer token for User A")
    parser.add_argument("--user-b-token", required=True, help="Bearer token for User B")
    parser.add_argument("--out", default="broken0bject-report.md",
                        help="Markdown report path (JSON is written next to it)")
    parser.add_argument("--allow-write", action="store_true",
                        help="Also replay POST/PUT/PATCH endpoints. "
                             "DELETE is never replayed. Default: read-only GETs only.")
    parser.add_argument("--delay", type=float, default=0.2,
                        help="Seconds between the A and B replays (default 0.2)")
    parser.add_argument("--timeout", type=float, default=10.0,
                        help="Request timeout in seconds (default 10)")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    # --- Phase 1 safety gate: localhost only -------------------------
    if not is_localhost(args.base_url):
        print(
            "ERROR: Phase 1 is lab-only. --base-url must be localhost "
            f"or 127.0.0.1, got: {args.base_url}",
            file=sys.stderr,
        )
        return 2

    try:
        endpoints = parse_spec(args.spec)
    except (FileNotFoundError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    if not endpoints:
        print(f"ERROR: no endpoints found in {args.spec}", file=sys.stderr)
        return 2

    print(f"broken0bject: {len(endpoints)} endpoint(s) from {args.spec}")
    print(f"broken0bject: target {args.base_url} (lab-only, localhost)")
    if not args.allow_write:
        print("broken0bject: read-only mode — GET/HEAD/OPTIONS only, DELETE never replayed")

    findings: list[Finding] = []
    skipped = 0
    with requests.Session() as session:
        for endpoint in endpoints:
            if endpoint.method == "DELETE":
                print(f"  SKIP {endpoint.label} — DELETE is never replayed")
                skipped += 1
                continue
            if not args.allow_write and endpoint.method not in READ_ONLY_METHODS:
                print(f"  SKIP {endpoint.label} — write method, use --allow-write in a lab")
                skipped += 1
                continue
            print(f"  TEST {endpoint.label} ... ", end="", flush=True)
            result_a, result_b = replay_endpoint(
                session, endpoint, args.base_url,
                args.user_a_token, args.user_b_token,
                timeout=args.timeout, delay=args.delay,
            )
            classification = classify(endpoint, result_a, result_b)
            findings.append(Finding(
                endpoint=endpoint, result_a=result_a, result_b=result_b,
                classification=classification,
                curl_a=curl_command(endpoint, args.base_url, args.user_a_token,
                                    user_label="A"),
                curl_b=curl_command(endpoint, args.base_url, args.user_b_token,
                                    user_label="B"),
            ))
            print(f"{classification.verdict} "
                  f"(A={result_a.status} B={result_b.status})")

    md_path, json_path = write_reports(args.out, findings, args.base_url, args.spec)
    confirmed = sum(1 for f in findings if f.classification.verdict == "CONFIRMED")
    safe = sum(1 for f in findings if f.classification.verdict == "SAFE")
    review = sum(1 for f in findings if f.classification.verdict == "REVIEW")
    print(f"\nbroken0bject: {len(findings)} tested, {skipped} skipped — "
          f"CONFIRMED={confirmed} SAFE={safe} REVIEW={review}")
    print(f"broken0bject: report written to {md_path}")
    print(f"broken0bject: JSON written to {json_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
