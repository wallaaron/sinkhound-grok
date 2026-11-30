---
name: auth-matrix
description: Build a route-by-route authentication and authorization matrix and hunt IDOR, tenant isolation gaps, and inconsistent enforcement. Use for scoped auth audits or Phase 4.
---

# Auth matrix

## Matrix columns

For every handler / resolver / consumer:

| Route or job | Auth required | Authz check | Object touched | Tenant scoped? | Notes |

## Hunt

1. List every entry point with `grep` / `glob` (routes, resolvers,
   controllers, queue handlers, websocket handlers).
2. For each, read the middleware, decorators, and inline checks.
3. Flag missing auth, missing object-level checks (IDOR/BOLA), missing
   tenant scope, and mass-assignable privileged fields.
4. Compare enforcement across REST vs GraphQL vs WebSocket vs jobs vs
   export/admin/internal/mobile variants of the same action.
5. Inspect JWT/OAuth/session handling for algorithm confusion, missing
   signature/expiry, weak secrets, token leakage, fixation, and
   redirect_uri / state / PKCE failures.

## Evidence bar

A missing check is a finding only when you show a reachable path from
an entry point with attacker-controlled input to the protected object
or action. Cite `file:line` for the handler and for the absent or
bypassed guard.
