"""Reporter: Markdown + JSON reports with HackerOne-ready PoCs."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from .differ import compare
from .models import Finding

POC_TEMPLATE = """### HackerOne-ready PoC

**Title:** Broken Access Control (BOLA/IDOR) on `{endpoint}` — User B can access User A's data

**Severity:** {severity}

**Description:**
{reason} The endpoint does not check that the authenticated user owns
the requested object before returning it.

**Steps to reproduce:**
1. Log in as User A and request the object:
   `{curl_a}`
2. Log in as User B (a different, low-privilege user) and replay the
   exact same request, only swapping the token:
   `{curl_b}`
3. Observe that User B receives HTTP {status_b} with User A's data,
   instead of HTTP 403 / 404.

**Note:** the curl commands above show `<TOKEN_A>` / `<TOKEN_B>`
instead of real tokens. Substitute your own token before replaying.

**Expected behaviour:** User B should receive HTTP 403 (Forbidden)
or 404 (Not Found) — the server must verify ownership before
returning the object.

**Impact:** An attacker with any low-privilege account can read
another user's private data by changing only the object ID.
With other object types the same flaw can expose invoices, profiles,
or documents belonging to other tenants.

**Fix:** Enforce an ownership / authorisation check on every
object-ID endpoint (server-side, before returning data), and add a
regression test that replays User A's request as User B and asserts
403 / 404.
"""


def build_markdown(findings: list[Finding], base_url: str, spec_path: str) -> str:
    counts = {"CONFIRMED": 0, "SAFE": 0, "REVIEW": 0}
    for finding in findings:
        counts[finding.classification.verdict] += 1
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lines = [
        "# broken0bject Report — BOLA / IDOR Replay",
        "",
        f"- **Target (lab only):** `{base_url}`",
        f"- **Spec:** `{spec_path}`",
        f"- **Generated:** {now}",
        f"- **Endpoints tested:** {len(findings)}",
        f"- **CONFIRMED BOLA:** {counts['CONFIRMED']} | "
        f"**SAFE:** {counts['SAFE']} | **REVIEW:** {counts['REVIEW']}",
        "",
        "- **Redaction:** curl commands in this report show `<TOKEN_A>` / "
        "`<TOKEN_B>` instead of real tokens — substitute your own token "
        "before replaying. Response bodies are never included in this "
        "report, only their lengths and whether they matched.",
        "",
        "## Summary",
        "",
        "| Endpoint | Verdict | Severity | A | B |",
        "|---|---|---|---|---|",
    ]
    for finding in findings:
        lines.append(
            f"| `{finding.endpoint.label}` | **{finding.classification.verdict}** | "
            f"{finding.classification.severity} | "
            f"{finding.result_a.status or '-'} | {finding.result_b.status or '-'} |"
        )
    lines += ["", "## Findings", ""]
    if not findings:
        lines.append("No endpoints were tested.")
    for i, finding in enumerate(findings, 1):
        ep = finding.endpoint
        lines += [
            f"### {i}. `{ep.label}` — {finding.classification.verdict}",
            "",
            f"- **Severity:** {finding.classification.severity}",
            f"- **Source:** `{ep.source}`",
            f"- **Object-ID endpoint:** {'yes' if ep.has_object_id else 'no'}",
            f"- **User A:** HTTP {finding.result_a.status or '-'} "
            f"({finding.result_a.elapsed_ms:.0f} ms)",
            f"- **User B:** HTTP {finding.result_b.status or '-'} "
            f"({finding.result_b.elapsed_ms:.0f} ms)",
            f"- **Reason:** {finding.classification.reason}",
            "",
            "**Replay as User A:**",
            "",
            f"```bash\n{finding.curl_a}\n```",
            "",
            "**Replay as User B:**",
            "",
            f"```bash\n{finding.curl_b}\n```",
            "",
        ]
        if finding.classification.verdict in {"CONFIRMED", "REVIEW"}:
            lines.append(POC_TEMPLATE.format(
                endpoint=ep.label,
                severity=finding.classification.severity,
                reason=finding.classification.reason,
                curl_a=finding.curl_a,
                curl_b=finding.curl_b,
                status_b=finding.result_b.status or "-",
            ))
    lines += [
        "## Safety",
        "",
        "This report was produced by broken0bject in lab-only mode against a "
        "localhost target, read-only by default. Do not replay these "
        "commands against a real system without written permission. "
        "Reports are redacted by design: no tokens and no response bodies "
        "are written to the report files.",
        "",
    ]
    return "\n".join(lines)


def build_json(findings: list[Finding], base_url: str, spec_path: str) -> dict:
    return {
        "tool": "broken0bject",
        "version": "0.1.0",
        "target": base_url,
        "spec": spec_path,
        "generated": datetime.now(timezone.utc).isoformat(),
        "summary": {
            verdict: sum(1 for f in findings if f.classification.verdict == verdict)
            for verdict in ("CONFIRMED", "SAFE", "REVIEW")
        },
        "findings": [
            {
                "endpoint": f.endpoint.label,
                "method": f.endpoint.method,
                "path": f.endpoint.path,
                "source": f.endpoint.source,
                "has_object_id": f.endpoint.has_object_id,
                "verdict": f.classification.verdict,
                "severity": f.classification.severity,
                "reason": f.classification.reason,
                "user_a_status": f.result_a.status,
                "user_b_status": f.result_b.status,
                # Redacted by design: full response bodies are NEVER
                # written to a report. Only lengths and whether the
                # (normalised) bodies matched are recorded.
                "user_a_body_length": len(f.result_a.body_text or ""),
                "user_b_body_length": len(f.result_b.body_text or ""),
                "bodies_equal": compare(
                    f.result_a.body_text, f.result_b.body_text
                ).equal,
                "curl_a": f.curl_a,
                "curl_b": f.curl_b,
            }
            for f in findings
        ],
    }


def write_reports(out_path: str | Path, findings: list[Finding],
                  base_url: str, spec_path: str) -> tuple[Path, Path]:
    """Write Markdown report to out_path and JSON next to it. Returns both paths."""
    md_path = Path(out_path)
    md_path.parent.mkdir(parents=True, exist_ok=True)
    md_path.write_text(build_markdown(findings, base_url, spec_path), encoding="utf-8")
    json_path = md_path.with_suffix(".json")
    json_path.write_text(
        json.dumps(build_json(findings, base_url, spec_path), indent=2),
        encoding="utf-8",
    )
    return md_path, json_path
