"""broken0bject command-line interface.

Usage:
    python -m broken0bject --spec examples/demo-openapi.yaml \\
        --base-url http://127.0.0.1:5000 \\
        --user-a-token broken0bject-alice-token \\
        --user-b-token broken0bject-bob-token \\
        --out report.md

Phase 1 safety: localhost targets only, read-only GETs by default.
Phase 2: --allow-write replays POST/PUT/PATCH in a lab and verifies
each write with a follow-up read as User A (BOPLA). DELETE is never
replayed, with or without --allow-write.
"""
from __future__ import annotations

import argparse
import sys

import requests

from .classifier import classify, classify_write
from .models import Finding
from .parsers import parse_spec
from .replay import (
    READ_ONLY_METHODS,
    WRITE_METHODS,
    curl_command,
    is_localhost,
    replay_endpoint,
    replay_write,
    verify_endpoint_for,
)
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
                        help="Also replay POST/PUT/PATCH endpoints (Phase 2, "
                             "BOPLA write testing). Each write is verified "
                             "with a follow-up read as User A. DELETE is "
                             "never replayed. Lab only — never use this "
                             "outside a lab you own.")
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
            "ERROR: broken0bject is lab-only. --base-url must be localhost "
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

    # Reads first, writes last (stable, keeps spec order within each
    # group). Writes mutate lab data, so testing the reads first keeps
    # their baselines clean whatever order the spec lists them in.
    endpoints = sorted(endpoints, key=lambda e: e.method in WRITE_METHODS)

    print(f"broken0bject: {len(endpoints)} endpoint(s) from {args.spec}")
    print(f"broken0bject: target {args.base_url} (lab-only, localhost)")
    if not args.allow_write:
        print("broken0bject: read-only mode — GET/HEAD/OPTIONS only, DELETE never replayed")
    else:
        print("broken0bject: write mode — POST/PUT/PATCH replayed in the lab, "
              "each write verified by a follow-up read as User A, DELETE never replayed")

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
            if endpoint.method in WRITE_METHODS:
                # Phase 2 BOPLA write test: baseline read (A), write (B),
                # follow-up read (A). The write is only fired because
                # --allow-write was given, in a lab.
                print(f"  TEST {endpoint.label} (write) ... ", end="", flush=True)
                baseline_a, write_b, verify_a = replay_write(
                    session, endpoint, args.base_url,
                    args.user_a_token, args.user_b_token,
                    timeout=args.timeout, delay=args.delay,
                )
                classification, changed = classify_write(
                    endpoint, baseline_a, write_b, verify_a)
                verify_ep = verify_endpoint_for(endpoint)
                findings.append(Finding(
                    endpoint=endpoint, result_a=baseline_a, result_b=write_b,
                    classification=classification,
                    # curl_a is the verify read as A, curl_b the write as B.
                    curl_a=curl_command(verify_ep, args.base_url, args.user_a_token,
                                        user_label="A"),
                    curl_b=curl_command(endpoint, args.base_url, args.user_b_token,
                                        user_label="B"),
                    kind="write",
                    verify=verify_a,
                    changed_fields=changed,
                ))
                changed_txt = ",".join(changed) if changed else "-"
                print(f"{classification.verdict} "
                      f"(B-write={write_b.status} verify={verify_a.status} "
                      f"changed={changed_txt})")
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
