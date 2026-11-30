---
name: deep-pass
description: Mandatory adversarial second pass that chains low-severity issues, rechecks guards on alternate paths, and closes the coverage ledger before reporting.
---

# Deep Pass

Run this after Phases 0–8 and before Phase 10. Repeat until no new
candidates appear.

## Chains

Look for multi-hop upgrades:

- Open redirect + OAuth `redirect_uri` prefix match → token theft
- SSRF + cloud metadata → credential theft
- Mass assignment + role field → privilege escalation
- Stored XSS + admin panel → account takeover
- Path traversal + file write + template dir → RCE
- Cache poison + privileged reader → cross-user data leak

## Rechecks

For every authorization check: is there an alternate path to the same
object or action that skips it?

For every validator: does the validated value equal the used value?
Watch re-decoding, re-parsing, truncation, and post-check normalization.

For every cache: can an attacker poison it, or can one user read
another's cached data?

For every background job: does it re-check permissions, or trust what
the request handler enqueued?

For error handling: do exceptions skip security checks, fail open, or
leak data?

For every LLM/agent output that reaches a tool, query, file, or shell:
treat it as untrusted input.

## Coverage ledger

Mark every entry point, source, and sink from Phases 0–2 as traced,
neutralized, or reported. Trace anything still unmarked now.
