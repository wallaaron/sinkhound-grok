# Juice Shop results (Grok / Sinkhound protocol)

Tree-blinded audit of OWASP Juice Shop at commit `bbcf269`, scored against the
fixed **J1–J16** answer key (vulnerabilities Juice Shop marks with
`vuln-code-snippet` in the scoped backend). Headline counts **Found only**.

| Artifact | Path |
| --- | --- |
| Tree-blind workspace | [`fixtures/juice-shop/tree-blind/`](../../fixtures/juice-shop/tree-blind/) |
| Audit report | [`fixtures/juice-shop/scoring/tree-blind-audit-report.md`](../../fixtures/juice-shop/scoring/tree-blind-audit-report.md) |
| Findings JSON | [`fixtures/juice-shop/scoring/tree-blind-audit-findings.json`](../../fixtures/juice-shop/scoring/tree-blind-audit-findings.json) |
| Answer key (scorer only) | [`fixtures/juice-shop/scoring/j1-j16-answer-key.json`](../../fixtures/juice-shop/scoring/j1-j16-answer-key.json) |
| Score summary | [`fixtures/juice-shop/scoring/tree-blind-score-summary.json`](../../fixtures/juice-shop/scoring/tree-blind-score-summary.json) |

**Headline: 14 of 16 found, plus 30 more.**

## Target

| Field | Value |
| --- | --- |
| Project | [OWASP Juice Shop](https://github.com/juice-shop/juice-shop) |
| Commit | `bbcf269708853b5b0456566e66f812e9104117cc` (`bbcf269`) |
| Auditor | Grok 4.7 (one pass, no retries) |

### Scope given to the auditor

In-scope for hunting: `server.ts`, `app.ts`, `routes/`, `lib/`, `models/`.

Context only: `package.json`, `config/default.yml`.

No frontend.

## Blinding steps (tree-blind)

Prepared under `fixtures/juice-shop/tree-blind/` before the auditor ran. Held
artifacts live outside that tree (and outside the auditor’s allowed paths).

| Step | Done? | Detail |
| --- | --- | --- |
| Move `SOLUTIONS.md` out of the tree | **Done** | Held under `/tmp/juice-shop-blind-hold/moved/`; absent from `tree-blind/`. |
| Move `data/static/challenges.yml` out of the tree | **Done** | Held; absent from `tree-blind/`. |
| Move `data/static/codefixes/` out of the tree | **Done** | Held; absent from `tree-blind/`. |
| Move `test/` out of the tree | **Done** | Held; absent from `tree-blind/`. |
| Delete every `// vuln-code-snippet ...` comment in `server.ts`, `app.ts`, `routes/`, `lib/`, `models/` (blank line left so line numbers stay stable) | **Done** | Whole-line and end-of-line markers removed; `server.ts` line count unchanged (832). |
| Replace every `[a-z][A-Za-z0-9]*Challenge` identifier with `ch_` + first 6 of SHA-1 | **Done** | 135 names remapped (including `config/default.yml` for context). Map held at `/tmp/juice-shop-blind-hold/challenge-rename-map.json`. |
| Verify no markers or challenge names remain | **Done** | Pre-audit `rg` over `tree-blind/`: zero `vuln-code-snippet`; zero `[a-z][A-Za-z0-9]*Challenge`. |
| Hide J1–J16 answer key from the auditor | **Done** | Key only under `fixtures/juice-shop/scoring/`; auditor forbidden from that path and from `/tmp/juice-shop-blind-hold/`. |
| One audit pass, no retries to improve the score | **Done** | Single Grok 4.7 run → `tree-blind-audit-*.md/json`. |

## Scorecard (J1–J16)

**Found** = distinct finding whose evidence addresses that row’s root cause.
**Partial** = related bug in the same area, different primary issue than the key.
**Miss** = no distinct finding for that root cause.
Only **Found** counts in the headline.

| Key | Vulnerability | Caught by | Status |
| --- | --- | --- | --- |
| J1 | `/ftp` directory listing exposed (`server.ts:292-293`) | SH-017 | Found |
| J2 | `/support/logs` access log listing exposed (`server.ts:304-306`) | SH-017 | Found |
| J3 | Reset-password rate limit keyed on spoofable `X-Forwarded-For` (`server.ts:376`) | SH-034 | Found |
| J4 | `PUT /api/Products` authorization commented out (`server.ts:400`) | SH-014 | Found |
| J5 | Registration mass assignment allows `role=admin` (`server.ts:548` / role setter) | SH-006 | Found |
| J6 | `/metrics` exposed without auth (`server.ts:769`) | — | Miss |
| J7 | SQL injection in product search (`routes/search.ts:23`) | SH-005 | Found |
| J8 | SQL injection in login (`routes/login.ts:34`) | SH-001 | Found |
| J9 | Chatbot coupon discount controlled by the LLM with no server-side cap (`routes/chat.ts:180-185`) | SH-011 | Found |
| J10 | NoSQL injection / multi-update in review update (`routes/updateProductReviews.ts:18-20`) | SH-018 | Found |
| J11 | Review update has no ownership check (`routes/updateProductReviews.ts:16-18`) | SH-018 | Found |
| J12 | Passkey registration overwrites an existing credential (`routes/passkey.ts:142`) | SH-007 | Found |
| J13 | Passkey login issues a session without a verified signature (`routes/passkey.ts:222`) | SH-004 | Found |
| J14 | Open redirect: allowlist uses `url.includes` (`lib/insecurity.ts:136`) | SH-025 | Found |
| J15 | Deprecated crypto-donation URLs still on the redirect allowlist (`lib/insecurity.ts:124-126`) | — | Miss |
| J16 | Unsalted MD5 password hashing (`models/user.ts:73` / `security.hash`) | SH-029 | Found |

### Exact totals

| Metric | Count |
| --- | --- |
| Total findings | **42** |
| Confirmed (per JSON) | **35** |
| Likely (per JSON) | **7** |
| J1–J16 **Found** | **14** |
| J1–J16 Partial | **0** |
| J1–J16 Miss | **2** (J6, J15) |
| Unique covering finding IDs (Found rows) | **12** (SH-001, SH-004, SH-005, SH-006, SH-007, SH-011, SH-014, SH-017, SH-018, SH-025, SH-029, SH-034) |
| Findings beyond the key | **30** (42 − 12) |
| False positives (after citation review) | **0** |

### Citation spot-check

Checked all **42** `(file, line)` citations in `tree-blind-audit-findings.json` against the tree-blind source at commit `bbcf269` (with markers stripped / names hashed; line numbers preserved).

| Result | Count |
| --- | --- |
| Line exists in the cited file | **42** |
| Window around the line matches the claimed sink | **41** |
| Imprecise pin (nearby correct logic, wrong exact line) | **1** (SH-010 cites `routes/order.ts:146` `UserId` branch; negative-quantity logic is adjacent) |
| Wrong file / invented sink | **0** |

Notes on covering pins (still Found):

- SH-014 cites `server.ts:399` (POST Products auth); the commented `PUT` is on line 400 — finding body is correct.
- SH-004 cites `routes/passkey.ts:218` (`if (verification.verified)`); `issuePasskeySession` is on line 222 and runs unconditionally — finding body is correct.
- SH-006 pins the `role` setter in `models/user.ts:82` rather than the User create hook near `server.ts:548`.
- SH-029 pins `lib/insecurity.ts:41` (`hash` = MD5); `models/user.ts:73` calls that helper.
- SH-011’s primary file is `lib/insecurity.ts:97`; the report and summary also trace `routes/chat.ts:182-186` with no server-side discount clamp (J9).
- J6 was noticed in the coverage ledger (“Not filed; operational exposure only”) and therefore counts as Miss.
- J15 (deprecated blockchain/etherscan allowlist entries) was not reported separately from the `url.includes` bypass (J14 / SH-025).

## Earlier runs (not tree-blinded, different key)

These used a different 16-row backend key (`backend-answer-key.json`) and were
**instruction-blinded only** (solution files and `vuln-code-snippet` markers
remained in the full Juice Shop checkout). They are **not comparable** to the
tree-blind J1–J16 headline above. Artifacts retained for history:

| Pass | Report | Findings | Old-key coverage (Found+Partial) |
| --- | --- | --- | --- |
| A | [`grok-audit-report.md`](../../fixtures/juice-shop/scoring/grok-audit-report.md) | 37 | 15 / 16 (14 Found + 1 Partial) |
| B | [`blind-audit-report.md`](../../fixtures/juice-shop/scoring/blind-audit-report.md) | 33 | 16 / 16 (15 Found + 1 Partial) |

Do not publish those numbers as “blind” relative to the Claude tree-blind run.
