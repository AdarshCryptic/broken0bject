# Security — broken0bject

## The rule: no real secrets, tokens, or private data in code or reports, ever

broken0bject is a security tool. It must not become a leak itself.

- **No real tokens, passwords, API keys, or private keys** in code,
  comments, examples, docs, or test fixtures. If a value would work
  against a real system, it does not belong in this repo.
- **Tokens come from CLI args only** (`--user-a-token`,
  `--user-b-token`). They are never hardcoded in the tool itself,
  never read from a file in the repo, and never printed.
- **Reports are redacted by design.** Curl commands in reports show
  `<TOKEN_A>` / `<TOKEN_B>` instead of real tokens — substitute your
  own token before replaying. Response bodies are never written to a
  report; the JSON report records only body lengths and whether the
  bodies matched. Classifier reasons never include owner values such
  as emails or user IDs. Write (BOPLA) findings record only the
  *names* of the fields User B changed, never their values.
- **Write mode (`--allow-write`) is lab-only, same as everything
  else.** It mutates the target: only use it in a lab you own, on
  localhost, against test accounts. Never use it on a real system,
  a shared environment, or a target you do not own — a write that
  succeeds there is real damage, not a test. Restart the demo API
  between runs for a clean state. DELETE is never replayed, even
  with `--allow-write`.
- **The only credentials in this repo are fake demo values**, used
  solely by the local demo API in `labs/demo-api` on `127.0.0.1`.
  They are allowlisted in `scripts/pre_upload_check.py` and are
  never valid against any real system. Do not add any other
  credential, even a "test" one, without the same treatment: fake,
  local-only, clearly labelled, and added to the allowlist.
- **Do not paste real report output into issues, PRs, or chat**
  without checking it first. Reports are redacted, but verify
  before sharing — see the checklist in the README.

## Before every GitHub upload

Run the checklist in the README ("Before every GitHub upload"):
`pytest`, `scripts/pre_upload_check.py`, read the diff, check the
report files. The check must pass (exit 0) before anything is
pushed. If it fails, fix every finding it lists — never upload
around it.

## If a real secret leaks

If a real token, password, or private data ever ends up in this
repo or in a report:

1. **Rotate / revoke it immediately** — assume it is compromised.
2. Remove it from the working tree and from git history
   (do not just delete the file in a new commit — history keeps it).
3. Re-run `scripts/pre_upload_check.py` and confirm it passes.
4. Check any reports generated with that token and delete or
   redact them.

## Reporting a security issue in this tool

If you find a leak or another security issue in broken0bject
itself, do not open a public issue with the details. Fix it
locally, verify with the tests and the pre-upload check, and
describe the fix without including any real credential or
private data.
