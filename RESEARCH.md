# Research summary (27 Dec 2026)
- AI code: syntax solved, security not — Veracode 2026 average security pass ~56%; DryRun vendor study: 26/30 agent PRs had a vulnerability (broken access control, client-trusted logic, OAuth state, unauthenticated websockets, unmounted rate limits, hardcoded JWT fallbacks).
- Review burden rising: BairesDev Q3 2026 — 67% spend more time reviewing AI code, 52% more debugging it.
- PR size: Google ~100 lines reasonable, 1000 too large; SmartBear/Cisco 200–400 lines per sitting, <500/hr. Large PRs wait ~4x longer past 400 lines (React sample).
- LLM reviewers: probabilistic, high false positives (Semgrep triage 14–18% true-positive), verdicts flip on rerun — deterministic floor + human/LLM judgment on top.
- Recurring AI failure clusters: auth gaps, happy-path/no error handling, missing validation, no timeouts/retries unbounded, secrets in code/logs, invented packages, tests that test nothing.
Sources: dev.to AI-PR checklist, TechWings review-system synthesis, Span PR-size analysis, runmypr PR-size guide (URLs in parent report).
