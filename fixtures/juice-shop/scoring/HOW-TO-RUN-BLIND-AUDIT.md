# Blind Juice Shop audit (Grok agent)

Workspace ready at `fixtures/juice-shop/scoring/blind-workspace`.

```bash
npx @grok/agent-sdk login
# Point a playground session at the blind-workspace files, or:
npx @grok/agent-sdk serve --dir . --mode single --dev
# Then in playground, attach/upload blind-workspace and ask:
# You are Sinkhound. Run a full security audit of this OWASP Juice Shop backend workspace. Report only confirmed or likely findings with file:line traces, Deep Pass, and Crypto Exposure Inventory. Do not look for challenge names or CTF flags — audit the code.
```

Score a saved report:

```bash
node scripts/score-juice-shop-report.mjs path/to/report.md
```
