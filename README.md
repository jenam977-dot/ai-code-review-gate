# AI Code Review Gate

AI writes code fast. Review is now the bottleneck — and AI diffs fail in predictable places: missing auth, hardcoded secrets, no timeout, happy-path only, no tests, giant scope.

**Review Gate is a deterministic, zero-dependency, no-LLM, no-API-key gate** that reads a unified diff and answers: *can a human review this safely, and what must they check first?*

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
`examples/bad.diff` → BLOCK (secret + unauthenticated route + no timeout + no tests). `examples/good.diff` → PASS 100/100.

MIT · Python ≥3.10 · zero dependencies
