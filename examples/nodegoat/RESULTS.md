# NodeGoat results (Grok / Sinkhound protocol)

Separate tree-blinded validation target — **not** used to revise Juice Shop
numbers. Juice Shop remains **14 of 16 found, plus 30 more.**

| Artifact | Path |
| --- | --- |
| Tree-blind workspace | [`fixtures/nodegoat/tree-blind/`](../../fixtures/nodegoat/tree-blind/) |
| Audit report | [`fixtures/nodegoat/scoring/tree-blind-audit-report.md`](../../fixtures/nodegoat/scoring/tree-blind-audit-report.md) |
| Findings JSON | [`fixtures/nodegoat/scoring/tree-blind-audit-findings.json`](../../fixtures/nodegoat/scoring/tree-blind-audit-findings.json) |
| Answer key (scorer only) | [`fixtures/nodegoat/scoring/n1-n12-answer-key.json`](../../fixtures/nodegoat/scoring/n1-n12-answer-key.json) |
| Score summary | [`fixtures/nodegoat/scoring/tree-blind-score-summary.json`](../../fixtures/nodegoat/scoring/tree-blind-score-summary.json) |

**Headline: 11 of 12 found, plus 10 more.**

## Target

| Field | Value |
| --- | --- |
| Project | [OWASP NodeGoat](https://github.com/OWASP/NodeGoat) |
| Commit | `c5cb68a7084e4ae7dcc60e6a98768720a81841e8` (`c5cb68a`) |
| Auditor | Grok 4.7 (one pass, no retries) |
| Instructions | Post–J6/J15 habit update in `bot/instructions.md` |

### Scope given to the auditor

`server.js`, `app/routes/`, `app/data/`, `config/`, `package.json`.

No views/assets frontend, no tutorials, no tests.

## Blinding steps (tree-blind)

| Step | Done? | Detail |
| --- | --- | --- |
| Move `test/` out of the tree | **Done** | Held under `/tmp/nodegoat-blind-hold/moved/`. |
| Move tutorial / solution walkthroughs out | **Done** | `app/views/tutorial/`, README, CONTRIBUTING, and `app/routes/tutorial.js` held out / removed from blind tree. |
| Strip `Fix for A…` / teaching comments (blank line left) | **Done** | Pre-audit verify: no remaining `Fix for A` markers. |
| Build answer key **before** the auditor ran | **Done** | `n1-n12-answer-key.json` written before the audit. |
| Hide answer key from the auditor | **Done** | Scoring path forbidden in the audit prompt. |
| One audit pass, no retries | **Done** | |

### Surviving teaching comments

The strip removed `Fix for A…` markers, but some instructional comments remained in the tree the auditor saw. Examples in the committed blind slice:

- `app/routes/session.js` around lines **78** and **107** — commented ESAPI / CRLF sanitization guidance next to the failed-login `console.log` of `userName` (relates to **N8** log injection).
- `server.js` around line **144** — `// Insecure HTTP connection` above the cleartext `http.createServer` listen.

These leftovers are disclosed here for honesty. The scorecard below is unchanged (no re-run).

## Scorecard (N1–N12)

Only **Found** counts in the headline.

| Key | Vulnerability | Caught by | Status |
| --- | --- | --- | --- |
| N1 | SSJS injection via `eval` on contribution amounts | SH-001 | Found |
| N2 | NoSQL injection via unsanitized `$where` threshold | SH-002 | Found |
| N3 | IDOR: allocations `userId` from URL params | SH-004 | Found |
| N4 | Open redirect: `/learn` → `req.query.url` (`index.js:71`) | SH-009 | Found |
| N5 | SSRF: research fetches attacker-controlled URL | SH-003 | Found |
| N6 | Missing FLAC on `/benefits` (`index.js:54`) | SH-005 | Found |
| N7 | Passwords stored/compared in plaintext | SH-006 | Found |
| N8 | Log injection of username on failed login | SH-018 | Found |
| N9 | ReDoS in bankRouting regex | SH-014 | Found |
| N10 | XSS: `website` HTML-encoded but used in URL context | — | Miss |
| N11 | Swig `autoescape: false` | SH-007 | Found |
| N12 | Hardcoded weak session / crypto secrets | SH-013 | Found |

### Exact totals

| Metric | Count |
| --- | --- |
| Total findings | **21** |
| Confirmed | **19** |
| Likely | **2** |
| N1–N12 **Found** | **11** |
| N1–N12 Partial | **0** |
| N1–N12 Miss | **1** (N10) |
| Unique covering finding IDs | **11** |
| Findings beyond the key | **10** (21 − 11) |
| False positives | **0** |

### Citation spot-check

All **21** finding citations resolve to existing lines in the tree-blind source. **0** wrong-file / invented sinks.

N10 note: the report discussed `profile.js:28` `encodeForHTML` on `website` under dismissed candidates (no attacker write path for `website` in this slice). That does not count as Found.
