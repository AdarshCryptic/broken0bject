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


POC_TEMPLATE_WRITE = """### HackerOne-ready PoC

**Title:** Broken Object Property Level Authorization (BOPLA) on `{endpoint}` — User B can change User A's data

**Severity:** {severity}

**Description:**
{reason} The endpoint does not check that the authenticated user owns
the object before applying the write, and the change persists.

**Steps to reproduce:**
1. Log in as User A and read the object, to record its state:
   `{curl_a}`
2. Log in as User B (a different, low-privilege user) and replay a
   write against the same object ID, only swapping the token:
   `{curl_b}`
3. Log in as User A again and read the object:
   `{curl_a}`
   Observe that the field(s) User B sent ({changed_fields}) now
   hold User B's values, instead of User A's original values.

**Note:** the curl commands above show `<TOKEN_A>` / `<TOKEN_B>`
instead of real tokens. Substitute your own token before replaying.

**Expected behaviour:** User B's write should be refused with
HTTP 403 (Forbidden) — the server must verify ownership before
applying a write, and must never let a user change another user's
fields, roles, or ownership.

**Impact:** An attacker with any low-privilege account can modify
another user's data by replaying a write against their object ID —
changing order status or amounts, escalating their own role, or
reassigning ownership. Unlike a read-only BOLA, the damage persists
in the database.

**Fix:** Enforce an ownership / authorisation check on every write
endpoint (server-side, before applying the change), allowlist the
fields a user may change (never accept `role`, `owner_id` or
`user_id` from the request body), and add a regression test that
replays User A's write as User B and asserts 403 / 404.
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
        "| Endpoint | Type | Verdict | Severity | A | B |",
        "|---|---|---|---|---|---|",
    ]
    for finding in findings:
        lines.append(
            f"| `{finding.endpoint.label}` | {finding.kind} | "
            f"**{finding.classification.verdict}** | "
            f"{finding.classification.severity} | "
            f"{finding.result_a.status or '-'} | {finding.result_b.status or '-'} |"
        )
    lines += ["", "## Findings", ""]
    if not findings:
        lines.append("No endpoints were tested.")
    for i, finding in enumerate(findings, 1):
        ep = finding.endpoint
        is_write = finding.kind == "write"
        header = [
            f"### {i}. `{ep.label}` — {finding.classification.verdict}",
            "",
            f"- **Severity:** {finding.classification.severity}",
            f"- **Source:** `{ep.source}`",
            f"- **Test type:** {'write (BOPLA)' if is_write else 'read (BOLA)'}",
            f"- **Object-ID endpoint:** {'yes' if ep.has_object_id else 'no'}",
        ]
        if is_write:
            verify = finding.verify
            if verify is not None:
                verify_line = (
                    f"- **Verify read as User A:** HTTP {verify.status or '-'} "
                    f"({verify.elapsed_ms:.0f} ms)"
                )
            else:
                verify_line = "- **Verify read as User A:** not run"
            header += [
                f"- **Baseline read as User A:** HTTP {finding.result_a.status or '-'} "
                f"({finding.result_a.elapsed_ms:.0f} ms)",
                f"- **Write as User B:** HTTP {finding.result_b.status or '-'} "
                f"({finding.result_b.elapsed_ms:.0f} ms)",
                verify_line,
                "- **Changed fields:** "
                + (", ".join(f"`{name}`" for name in finding.changed_fields)
                   if finding.changed_fields else "none"),
            ]
        else:
            header += [
                f"- **User A:** HTTP {finding.result_a.status or '-'} "
                f"({finding.result_a.elapsed_ms:.0f} ms)",
                f"- **User B:** HTTP {finding.result_b.status or '-'} "
                f"({finding.result_b.elapsed_ms:.0f} ms)",
            ]
        header += [
            f"- **Reason:** {finding.classification.reason}",
            "",
        ]
        if is_write:
            header += [
                "**Baseline / verify read as User A:**",
                "",
                f"```bash\n{finding.curl_a}\n```",
                "",
                "**Write as User B:**",
                "",
                f"```bash\n{finding.curl_b}\n```",
                "",
            ]
        else:
            header += [
                "**Replay as User A:**",
                "",
                f"```bash\n{finding.curl_a}\n```",
                "",
                "**Replay as User B:**",
                "",
                f"```bash\n{finding.curl_b}\n```",
                "",
            ]
        lines += header
        if finding.classification.verdict in {"CONFIRMED", "REVIEW"}:
            if is_write:
                lines.append(POC_TEMPLATE_WRITE.format(
                    endpoint=ep.label,
                    severity=finding.classification.severity,
                    reason=finding.classification.reason,
                    curl_a=finding.curl_a,
                    curl_b=finding.curl_b,
                    changed_fields=(
                        ", ".join(f"`{name}`" for name in finding.changed_fields)
                        if finding.changed_fields else "none confirmed"
                    ),
                ))
            else:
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
        "localhost target, read-only by default. Write findings (BOPLA) only "
        "exist when the run used `--allow-write` in a lab: writes mutate lab "
        "data, so restart the demo API between runs for a clean state, and "
        "never use `--allow-write` outside a lab you own. Do not replay these "
        "commands against a real system without written permission. "
        "Reports are redacted by design: no tokens and no response bodies "
        "are written to the report files.",
        "",
    ]
    return "\n".join(lines)


def build_json(findings: list[Finding], base_url: str, spec_path: str) -> dict:
    return {
        "tool": "broken0bject",
        "version": "0.2.0",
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
                "kind": f.kind,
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
                # Phase 2 (BOPLA writes): the follow-up read as User A
                # and the field names B changed (never their values).
                # For read findings these are None / 0 / [].
                "verify_status": f.verify.status if f.verify is not None else None,
                "verify_body_length": (
                    len(f.verify.body_text or "") if f.verify is not None else 0
                ),
                "changed_fields": list(f.changed_fields),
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
