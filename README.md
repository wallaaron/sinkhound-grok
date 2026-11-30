# Sinkhound (Grok Build)

**An open-source Grok Build agent that reviews your codebase for security issues and backs each finding with a file and line trace and a suggested fix.**

Sinkhound traces every external input to every place it can do damage (the "sink"), audits every permission check, state transition, secret, dependency, and config file, then tries to disprove each finding before reporting it. What survives comes back with a file and line trace and a suggested fix you can verify.

This repository is the [Agent SDK](https://cursor.com/docs/agent-sdk) port of [Sinkhound for Claude Code](https://github.com/wallaaron/sinkhound).

## Why "Sinkhound"

In security analysis, data flows from a **source** (untrusted input) to a **sink** (a dangerous operation like a SQL query, shell command, or file write). Sinkhound hunts those paths down, including the multi-hop ones that cross files, services, background jobs, and databases.

## What it audits

| Area | Coverage |
|---|---|
| Input to sink tracing | Injection (SQL, NoSQL, command, template, LDAP, header), XSS, SSRF, path traversal, deserialization, open redirect, ReDoS, prompt injection into agent tools |
| Authentication and authorization | Route-by-route permission matrix, IDOR/BOLA, tenant isolation, mass assignment, JWT/OAuth/session flaws, inconsistent enforcement across REST, GraphQL, WebSocket, and jobs |
| State transitions | Workflow skipping, race conditions, TOCTOU, replay, idempotency, boundary values |
| Secrets and crypto | Hardcoded secrets, secrets in logs, insecure fallbacks, weak crypto, non-constant-time comparisons |
| RSA exposure and post-quantum readiness | Inventory of RSA in SSH, TLS, JWTs, signing, and key wrapping; migration paths to Ed25519, ECDSA, or hybrid ML-KEM |
| Dependencies and supply chain | Known CVEs with reachability, unpinned versions, install scripts, GitHub Actions script injection and `pull_request_target` risks |
| Configuration and infrastructure | CORS, CSP, cookies, debug modes, uploads, Docker, Kubernetes, Terraform and cloud IAM |

## How it works

1. **Map** the system: frameworks, entry points, trust boundaries, data stores, deployment surface.
2. **Inventory** every source and every sink.
3. **Trace** sources to sinks across functions, files, services, queues, and stored data.
4. **Audit** authorization, state transitions, secrets, dependencies, and configuration.
5. **Deep Pass**: a mandatory second, adversarial pass that chains low-severity issues into high-severity ones and rechecks every guard for alternate paths.
6. **Disprove**: every candidate is tested against upstream guards. Only reachable, unguarded issues are reported.

## Install

```bash
git clone https://github.com/wallaaron/sinkhound-grok.git
cd sinkhound-grok
npm install
```

Requires Node 22.13+.

## Local playground

```bash
npx @grok/agent-sdk login
npx @grok/agent-sdk dev
```

Open the playground URL the CLI prints. Paste or mount the codebase you want audited, then ask:

```text
Run a full Sinkhound security audit of this codebase.
```

Scoped runs:

```text
Build only the Crypto Exposure Inventory for this repo.
Audit authorization across every API route.
Run the Deep Pass on the payments service.
```

## GitHub pull request audits

1. Edit `bot/lib/repos.ts` so `REPOS` lists the repositories Sinkhound should watch (same GitHub owner).
2. Connect those repos to your Cursor GitHub account.
3. Run with Cursor events:

```bash
npx @grok/agent-sdk login
npx @grok/agent-sdk serve --dir . --cursor-events --repo wallaaron/your-app
```

Replay a PR locally:

```bash
npx @grok/agent-sdk github replay https://github.com/owner/repo/pull/1 --dir .
```

On each watched PR, Sinkhound seeds the diff plus changed file contents, runs the audit, and posts one review comment via `post_findings`.

## Validate / pressure test

```bash
npx @grok/agent-sdk validate --dir .
npx @grok/agent-sdk info --dir . --json
npm run check
npm run pressure
npx @grok/agent-sdk eval --dir . --list
```

`npm run pressure` is credential-free: unit tests, Juice Shop fixture oracle,
validate, typecheck, serve health/info, and closed-world tool failures. Model
evals need `npx @grok/agent-sdk login` (or `CURSOR_API_KEY`), then:

```bash
npx @grok/agent-sdk eval --dir . --tag smoke
npx @grok/agent-sdk eval --dir . --tag pressure
npx @grok/agent-sdk eval --dir . --tag juice-shop
```

### OWASP Juice Shop fixture

`fixtures/juice-shop/` is a curated MIT slice of
[OWASP Juice Shop](https://github.com/juice-shop/juice-shop) used by the
credential-free oracle (`npm run pressure:juice-shop`) and by evals under
`--tag juice-shop`.

## Blind test

One **tree-blinded** Grok 4.7 audit of OWASP Juice Shop commit `bbcf269` is
checked in under `fixtures/juice-shop/tree-blind/` (markers and challenge
names stripped; solutions / challenges.yml / codefixes / tests held out of
tree). Scored against the fixed J1–J16 `vuln-code-snippet` key.

Documented results (blinding checklist, scorecard, citation spot-check, exact
counts): **[examples/juice-shop/RESULTS.md](examples/juice-shop/RESULTS.md)**.

Headline (Found only):

- **14 of 16 found, plus 30 more.**
- **42** total findings; **0** false positives after citation review
- **2** Miss (J6 `/metrics`, J15 deprecated crypto-donation allowlist URLs)

Earlier instruction-only runs (not tree-blinded, different answer key) are
kept in RESULTS.md under “Earlier runs” and must not be labeled blind.

### Miss-habit regression evals

`evals/miss-habits.eval.ts` (tag `miss-habits`) gates the two Juice Shop miss
classes with tiny synthetic apps:

- Unauthenticated `/metrics` must be a filed finding (not ledger-only).
- Stale redirect-allowlist entries must be reported separately from matching.

```bash
npx @grok/agent-sdk eval --dir . --tag miss-habits
```

### OWASP NodeGoat (separate tree-blind validation)

A second tree-blinded Grok 4.7 audit of [OWASP NodeGoat](https://github.com/OWASP/NodeGoat)
commit `c5cb68a` lives under `fixtures/nodegoat/`. Answer key built before the
run. **Does not change the Juice Shop headline.**

Results: **[examples/nodegoat/RESULTS.md](examples/nodegoat/RESULTS.md)** —
**11 of 12 found, plus 10 more.**

## GitHub Cursor events

The channel uses `cursorAccount: true` so local playground serve works without
a login. To ingest PR events, pass repos at serve/deploy time:

```bash
npx @grok/agent-sdk serve --dir . --cursor-events --repo owner/name
npx @grok/agent-sdk deploy --dir . --cursor-events-repo owner/name
```

Also keep `bot/lib/repos.ts` in sync so `watches()` accepts those repos.

## Guardrails

- **Read-only.** Harness tools are limited to `read`, `grep`, `glob`, and `ls`. No shell, no edits.
- **No live attacks.** It never sends traffic to production, staging, or third-party systems.
- **No invented evidence.** Every finding cites a file and line it actually read.

## Repository layout

```
.
├── bot/
│   ├── agent.ts              # Model + read-only harness tools
│   ├── instructions.md       # Full Sinkhound audit protocol
│   ├── channels/github.ts    # PR audits via Cursor GitHub connection
│   ├── lib/repos.ts          # Watched GitHub repos
│   ├── skills/               # deep-pass, crypto-inventory, auth-matrix
│   └── tools/post_findings.ts
├── evals/
├── LICENSE
└── README.md
```

## Limitations

Sinkhound is static analysis by a model. It does not replace dynamic testing, a penetration test, or human review for high-stakes releases. Runtime configuration it cannot see is flagged as an unconfirmed lead.

## Responsible use

Only run Sinkhound on code you own or are authorized to assess. Treat its reports as sensitive: they describe how to exploit your systems.

## Third-party code

Vendored audit fixtures keep their upstream licenses next to the code:

| Project | License | Upstream commit | Path |
| --- | --- | --- | --- |
| [OWASP Juice Shop](https://github.com/juice-shop/juice-shop) | MIT ([`fixtures/juice-shop/LICENSE`](fixtures/juice-shop/LICENSE)) | `bbcf269708853b5b0456566e66f812e9104117cc` | `fixtures/juice-shop/` |
| [OWASP NodeGoat](https://github.com/OWASP/NodeGoat) | Apache-2.0 ([`fixtures/nodegoat/LICENSE`](fixtures/nodegoat/LICENSE)) | `c5cb68a7084e4ae7dcc60e6a98768720a81841e8` | `fixtures/nodegoat/` |

NodeGoat has no upstream `NOTICE` file. This repository’s own code remains MIT ([LICENSE](LICENSE)).

## License

MIT. See [LICENSE](LICENSE).

## Author

Built by [Aaron Wall](https://linkedin.com/in/aaronmwall). Issues and pull requests welcome.
