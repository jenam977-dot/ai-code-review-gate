# AI Code Review Gate

AI writes code fast. Review is now the bottleneck — and AI diffs fail in predictable places: missing auth, hardcoded secrets, no timeout, happy-path only, no tests, giant scope.

**Review Gate is a deterministic, zero-dependency, no-LLM, no-API-key gate** that reads a unified diff and answers: *can a human review this safely, and what must they check first?*

As a GitHub Action:

```yaml
- uses: actions/checkout@v4
  with:
    fetch-depth: 0
- uses: jenam977-dot/ai-code-review-gate@v0.2.0
  with:
    base: origin/main
    fail-on: high
```

Or directly:

```bash
pip install ai-code-review-gate
review-gate --base origin/main
git diff | review-gate --diff -
review-gate --diff pr.diff --format html --output report.html
```

## What it checks
- **Diff risk**: >400 lines (review quality drops), >1000 (split it), >20 files scope creep
- **Missing tests**: source changed, zero test files; assertions removed; tests skipped
- **Secrets** (values always redacted), shell/eval, SQL string-building, XSS sinks, wildcard CORS, TLS verify off, weak JWT fallback
- **Auth**: new route with no visible guard; webhook without signature/idempotency evidence
- **Timeouts**: HTTP calls without timeout, fetch without abort, unbounded retry loops
- **Complexity**: branch-density added per file; migration without rollback; dependency manifest changes; money-as-float; swallowed exceptions; sensitive logging

Output: risk score 0–100 + grade, verdict **PASS / REVIEW / BLOCK**, findings with fix per finding, and a **reviewer checklist generated from what actually changed**. Table / JSON / Markdown / self-contained HTML. CI gates `--fail-on` / `--min-score`, exit 0/1/2.

## Why deterministic?
LLM reviewers are probabilistic — same diff, different verdict. This gate is the floor that never changes its mind; use an LLM/human review on top for judgment.

## Examples

Sample output (`review-gate --diff examples/bad.diff`, exit 1):

```text
AI Code Review Gate: BLOCK  score 41/100 (D)  files 1 +6 -0
[CRITICAL] RG001 Hardcoded secret app.py:2 — API_KEY = '[REDACTED]' | Fix: Move to environment/secret manager and rotate if real.
[HIGH] RG102 Source changed with no tests (diff):0 — 1 source file(s), 0 test files | Fix: Add/update tests for new behavior and edge cases.
[HIGH] RG021 New route with no visible auth guard app.py:3 — @app.post("/admin/delete") | Fix: Verify authentication AND object-level authorization.
[HIGH] RG020 HTTP call without timeout app.py:5 — return requests.post("https://example.com/delete") | Fix: Set explicit timeout and handle timeout errors.
[LOW] RG010 TODO/FIXME added app.py:6 — # TODO check auth later | Fix: Resolve or link an issue with owner.
```
`examples/bad.diff` → BLOCK (secret + unauthenticated route + no timeout + no tests). `examples/good.diff` → PASS 100/100.

MIT · Python ≥3.10 · zero dependencies

## Contributing

Issues and pull requests are welcome. Please include a minimal reproduction
(input file or scenario) for bugs, and a failing test for behaviour changes.

```bash
pip install -e . pytest
python -m pytest -q
```

Keep changes small and deterministic: no network calls in tests, no new
runtime dependencies without discussion, and never print secret values in
reports or test output.
