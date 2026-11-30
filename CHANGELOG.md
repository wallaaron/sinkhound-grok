# Changelog

## Unreleased

## 1.0.0

### Fixed

- **J6-class miss habit:** `bot/instructions.md` now requires filing any
  unauthenticated endpoint that exposes internal/operational data (metrics,
  detailed health, debug, logs, config dumps, admin consoles) as a severity
  finding. The coverage ledger is not a place to park real issues.
- **J15-class miss habit:** For every allowlist/denylist, the auditor must
  review the entries themselves (stale, unowned, overly broad, third-party)
  and report those separately from flaws in matching logic.

### Added

- Regression evals in `evals/miss-habits.eval.ts` (`--tag miss-habits`):
  unauthenticated `/metrics` and a redirect allowlist with stale
  crypto-donation URLs.
- Tree-blind OWASP NodeGoat validation (commit `c5cb68a`) under
  `fixtures/nodegoat/` with results in `examples/nodegoat/RESULTS.md`
  (**11 of 12 found, plus 10 more.**). Juice Shop published score remains
  **14 of 16 found, plus 30 more.**
- Upstream license files beside vendored fixtures; README third-party table.
- Honest note in NodeGoat RESULTS about surviving teaching comments.
