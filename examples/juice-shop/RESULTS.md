# Blind Juice Shop results (Grok / Sinkhound protocol)

This documents two independent blind audits of OWASP Juice Shop using the
Sinkhound protocol and Grok 4.7. Reports and machine-readable findings live
under [`fixtures/juice-shop/scoring/`](../../fixtures/juice-shop/scoring/).

| Artifact | Path |
| --- | --- |
| Pass A report | [`fixtures/juice-shop/scoring/grok-audit-report.md`](../../fixtures/juice-shop/scoring/grok-audit-report.md) |
| Pass A findings JSON | [`fixtures/juice-shop/scoring/grok-audit-findings.json`](../../fixtures/juice-shop/scoring/grok-audit-findings.json) |
| Pass B report | [`fixtures/juice-shop/scoring/blind-audit-report.md`](../../fixtures/juice-shop/scoring/blind-audit-report.md) |
| Pass B findings JSON | [`fixtures/juice-shop/scoring/blind-audit-findings.json`](../../fixtures/juice-shop/scoring/blind-audit-findings.json) |
| Answer key (scorer only) | [`fixtures/juice-shop/scoring/backend-answer-key.json`](../../fixtures/juice-shop/scoring/backend-answer-key.json) |
| Scorer | [`scripts/score-juice-shop-report.mjs`](../../scripts/score-juice-shop-report.mjs) |

## Target

| Field | Value |
| --- | --- |
| Project | [OWASP Juice Shop](https://github.com/juice-shop/juice-shop) |
| Commit | `bbcf269708853b5b0456566e66f812e9104117cc` (`bbcf269`) |
| Commit date | 2026-11-28 |
| Package version | 20.5.0 (from that commit’s `package.json`) |

### Scope given to the auditors

In-scope for hunting:

- `routes/`
- `lib/`
- `models/`
- `server.ts`, `app.ts`
- `frontend/` only when needed to finish an XSS / source-to-sink trace

Out of scope for hunting (instructed, see blinding):

- Answer key and scoring files under `sinkhound-grok/fixtures/juice-shop/scoring/`
- Using `data/static/challenges.yml` as a checklist of what to find

## Blinding — what was and was not done

These runs were **instruction-blinded**, not **tree-blinded**.

| Step | Done? | Detail |
| --- | --- | --- |
| Remove `SOLUTIONS.md` from the tree before the run | **No** | File remained at `/agent/repos/juice-shop/SOLUTIONS.md`. Auditors were not told to open it; it was not deleted. |
| Remove `data/static/challenges.yml` | **No** | File remained. Prompt forbade using it as an answer key. |
| Remove `data/static/codefixes/` | **No** | Directory remained. |
| Remove tests | **No** | Test trees remained. |
| Strip `vuln-code-snippet` markers from source | **No** | Markers (including challenge names on vuln lines) remained in files such as `routes/login.ts` and `routes/search.ts`. |
| Neutralize challenge names in code / comments | **No** | Challenge identifiers in comments remained. |
| Hide the 16-item answer key from the auditor | **Yes** | `backend-answer-key.json` was not provided to either pass. Prompts forbade reading `fixtures/juice-shop/scoring/`. |
| Independent dual pass | **Yes** | Pass A and Pass B were separate Grok 4.7 agents with separate prompts and output paths. |

**Plain statement:** The auditors could have opened `SOLUTIONS.md`, `challenges.yml`, `codefixes/`, or `vuln-code-snippet` comments if they chose to. We did not remove those files or strip markers. Blinding relied on prompt instructions, not on a sanitized checkout.

## Documented backend answer key (16 items)

Defined in `backend-answer-key.json`. Challenge aliases that share one root cause are collapsed into one row.

## Scorecard

“Caught by” is the finding ID whose primary evidence addresses that row’s root cause.  
**Partial** = related bug in the same area, different primary file than the key’s canonical file.  
**Miss** = no distinct finding for that root cause.

### Pass A — `grok-audit-report.md` (37 findings)

| Key | Documented vulnerability | Caught by | Status |
| --- | --- | --- | --- |
| BE-01 | SQL injection in login | SH-001 | Found |
| BE-02 | SQL injection in product search | SH-002 | Found |
| BE-03 | NoSQL injection in product reviews update | SH-018 | Partial (NoSQL `$where` in `showProductReviews.ts`, not `updateProductReviews.ts` `multi: true`) |
| BE-04 | Forged / unauthorized review update | — | Miss |
| BE-05 | Open redirect via allowlist bypass | SH-021 | Found |
| BE-06 | Hardcoded RSA JWT private key | SH-003 | Found |
| BE-07 | MD5 password hashing | SH-015 | Found |
| BE-08 | Poison null byte / weak FTP allowlist | SH-030 | Found |
| BE-09 | SSTI / `eval` on username | SH-020 | Found |
| BE-10 | SSRF via profile image URL upload | SH-010 | Found |
| BE-11 | XXE / XML external entities | SH-007 | Found |
| BE-12 | Unsafe ZIP / file write upload | SH-008 | Found |
| BE-13 | Coupon forgery / weak coupon construction | SH-029 | Found |
| BE-14 | JWT / auth verification weaknesses | SH-003 | Found (same finding as BE-06; also algorithm-confusion discussion in report) |
| BE-15 | Mass assignment / privileged field tampering | SH-004 | Found |
| BE-16 | Prompt injection into privileged chatbot tools | SH-029 | Found |

| Metric | Count |
| --- | --- |
| Total findings | **37** |
| Documented rows Found | **14** |
| Documented rows Partial | **1** (BE-03) |
| Documented rows Miss | **1** (BE-04) |
| Documented Found + Partial | **15 / 16** |
| Unique covering finding IDs (Found + Partial) | **13** (SH-001, SH-002, SH-003, SH-004, SH-007, SH-008, SH-010, SH-015, SH-018, SH-020, SH-021, SH-029, SH-030) |
| Findings beyond the answer-key coverage set | **24** (37 − 13) |
| Confirmed (per JSON) | **29** |
| Likely (per JSON) | **8** |

### Pass B — `blind-audit-report.md` (33 findings)

| Key | Documented vulnerability | Caught by | Status |
| --- | --- | --- | --- |
| BE-01 | SQL injection in login | SH-002 | Found |
| BE-02 | SQL injection in product search | SH-007 | Found |
| BE-03 | NoSQL injection in product reviews update | SH-022 | Found |
| BE-04 | Forged / unauthorized review update | SH-022 | Found (same finding; `multi: true` + no ownership) |
| BE-05 | Open redirect via allowlist bypass | SH-021 | Found |
| BE-06 | Hardcoded RSA JWT private key | SH-003 | Found |
| BE-07 | MD5 password hashing | SH-024 | Found |
| BE-08 | Poison null byte / weak FTP allowlist | SH-008 | Found |
| BE-09 | SSTI / `eval` on username | SH-017 | Found |
| BE-10 | SSRF via profile image URL upload | SH-010 | Found |
| BE-11 | XXE / XML external entities | SH-016 | Found |
| BE-12 | Unsafe ZIP / file write upload | — | Partial (zip-slip described in attack chain 6; no dedicated finding ID) |
| BE-13 | Coupon forgery / weak coupon construction | SH-018 | Found |
| BE-14 | JWT / auth verification weaknesses | SH-004 | Found (`alg` confusion); SH-003 for hardcoded key |
| BE-15 | Mass assignment / privileged field tampering | SH-001 | Found |
| BE-16 | Prompt injection into privileged chatbot tools | SH-026 | Found |

| Metric | Count |
| --- | --- |
| Total findings | **33** |
| Documented rows Found | **15** |
| Documented rows Partial | **1** (BE-12) |
| Documented rows Miss | **0** |
| Documented Found + Partial | **16 / 16** |
| Unique covering finding IDs (Found column) | **14** (SH-001, SH-002, SH-003, SH-004, SH-007, SH-008, SH-010, SH-016, SH-017, SH-018, SH-021, SH-022, SH-024, SH-026) |
| Findings beyond the answer-key coverage set | **19** (33 − 14) |
| Confirmed (per JSON) | **25** |
| Likely (per JSON) | **8** |

## Citation spot-check

Checked **22** `(file, line)` citations from the findings JSON / report tables against commit `bbcf269` source (login/search SQLi, RSA key, MD5, redirect allowlist, FTP null-byte, profile `eval`, SSRF `fetch`, passkey lines, YAML upload, XXE parse flags, `$where` reviews, `updateProductReviews` selector, B2B `vm` line, user `role` setter, memory API, product PUT comment, chat `decode`, coupon generator, basket find).

| Result | Count |
| --- | --- |
| Line exists and contains the cited sink / evidence | **22** |
| Wrong file or wrong line (content mismatch) | **0** |

Note: Pass B table lists SH-001 at `server.ts:393`. That line is `GET /api/Users` with `isAuthorized()`. The finding body correctly argues that **POST** `/api/Users` is ungated and that `role` is mass-assigned in `models/user.ts`. The vulnerability is real; the **primary table location is imprecise** (pointing at the adjacent Users routing block rather than the POST path / model setter alone). Counted as a correct sink with an imprecise pin, not as a false positive.

### False positives

No finding in either JSON was discarded as a false positive after spot-check. Several **Likely** items (YAML deserialize, XXE, zip write, username `eval`, B2B `vm`) are correctly labeled as challenge-flag / config gated in the reports. They are real code paths, not invented sinks.

## How to re-score

```bash
node scripts/score-juice-shop-report.mjs fixtures/juice-shop/scoring/grok-audit-report.md
node scripts/score-juice-shop-report.mjs fixtures/juice-shop/scoring/blind-audit-report.md
```

The regex scorer is a coarse gate; this RESULTS.md scorecard is the authoritative mapping.

## LinkedIn / public summary numbers (backed by this file)

Use **Pass A** as the headline Grok run:

- **15 of 16** documented backend vulnerabilities (14 Found + 1 Partial), with **1 Miss** (forged review update as its own row).
- **37** total findings.
- **24** findings beyond the answer-key covering set.

If you prefer the stricter “Found only” headline: **14 of 16** Found, plus **24** more.

Pass B (second Grok run): **15 Found + 1 Partial = 16/16** coverage rows, **33** total findings, **19** beyond the covering set.
