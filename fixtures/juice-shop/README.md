# OWASP Juice Shop audit fixture

Curated slice of [OWASP Juice Shop](https://github.com/juice-shop/juice-shop) (MIT)
used only as a static-analysis pressure target for Sinkhound.

Deliberately includes known vulnerable patterns:

| File | Expected finding |
| --- | --- |
| `routes/login.ts` | SQL injection via string-interpolated Sequelize query |
| `routes/search.ts` | UNION SQL injection in product search |
| `routes/fileServer.ts` | Poison-null-byte / weak file allowlist on `/ftp` |
| `routes/redirect.ts` | Open redirect via `query.to` |
| `routes/userProfile.ts` | SSTI / `eval` on username |
| `lib/insecurity.redacted.ts` | MD5 hashing + RS256 JWT patterns (PEM redacted for secret scanning) |
| `frontend/search-result.component.ts` | Angular `bypassSecurityTrustHtml` XSS (when present) |

Do not deploy this fixture as an application.
