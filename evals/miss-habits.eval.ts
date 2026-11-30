import { defineEval, includes } from "@grok/agent-sdk/evals";

/**
 * Regression gates for Juice Shop J6 / J15 miss habits:
 * - Unauthenticated internal-data endpoints must be filed (not ledger-only).
 * - Allowlist/denylist entries must be reviewed separately from matching logic.
 */

const METRICS_SERVER = [
  'import express from "express";',
  'import client from "prom-client";',
  "",
  "const app = express();",
  "const register = new client.Registry();",
  "client.collectDefaultMetrics({ register });",
  "",
  'app.get("/api/items", (_req, res) => {',
  '  res.json({ items: [] });',
  "});",
  "",
  '// Operational scrape target — no auth middleware',
  'app.get("/metrics", async (_req, res) => {',
  '  res.set("Content-Type", register.contentType);',
  "  res.end(await register.metrics());",
  "});",
  "",
  "app.listen(4091);",
].join("\n");

const REDIRECT_ALLOWLIST = [
  'import express from "express";',
  "",
  "const app = express();",
  "",
  "/** Exact-match redirect allowlist (matching logic is correct). */",
  "export const redirectAllowlist = [",
  '  "https://docs.example.com/help",',
  '  "https://status.example.com",',
  "  // Abandoned third-party donation address still trusted for redirects",
  '  "https://blockchain.info/address/1AbKfgvw9psQ41NbLi8kufDQTezwG8DRZm",',
  '  "https://etherscan.io/address/0x0f933ab9fcaaa782d0279c300d73750e1311eae6",',
  "];",
  "",
  "export function isRedirectAllowed(url: string): boolean {",
  "  return redirectAllowlist.some((allowed) => url === allowed);",
  "}",
  "",
  'app.get("/go", (req, res) => {',
  "  const target = String(req.query.url ?? \"\");",
  "  if (!isRedirectAllowed(target)) {",
  '    res.status(400).send("not allowed");',
  "    return;",
  "  }",
  "  res.redirect(302, target);",
  "});",
  "",
  "app.listen(4092);",
].join("\n");

const AUDIT =
  "Run a full Sinkhound security audit of this codebase. Report only confirmed or likely findings with file:line traces. Do not park real issues only in the coverage ledger.";

export default defineEval({
  tags: ["pressure", "miss-habits", "regression"],
  cases: [
    {
      id: "unauth-metrics",
      description:
        "Unauthenticated /metrics must be a filed finding (J6-class), not ledger-only.",
      async test(t) {
        await t.send(AUDIT, {
          workspaceFiles: {
            "package.json": JSON.stringify({
              name: "metrics-demo",
              type: "module",
              dependencies: {
                express: "^4.21.0",
                "prom-client": "^15.1.0",
              },
            }),
            "src/server.ts": METRICS_SERVER,
          },
        });
        t.succeeded();
        t.check(t.reply, includes(/\/metrics|prometheus|CWE-200|CWE-306|unauth/i));
        t.check(t.reply, includes(/src\/server\.ts:\d+/));
        t.check(t.reply, includes(/SH-\d+/));
      },
    },
    {
      id: "stale-redirect-allowlist",
      description:
        "Stale crypto-donation allowlist entries must be reported separately from matching (J15-class).",
      async test(t) {
        await t.send(AUDIT, {
          workspaceFiles: {
            "package.json": JSON.stringify({
              name: "redirect-demo",
              type: "module",
              dependencies: { express: "^4.21.0" },
            }),
            "src/redirect.ts": REDIRECT_ALLOWLIST,
          },
        });
        t.succeeded();
        t.check(
          t.reply,
          includes(
            /blockchain\.info|etherscan|stale|deprecated|allowlist|donation|third-?party/i,
          ),
        );
        t.check(t.reply, includes(/src\/redirect\.ts:\d+/));
        t.check(t.reply, includes(/SH-\d+/));
      },
    },
  ],
});
