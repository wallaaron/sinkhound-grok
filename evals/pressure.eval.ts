import { defineEval, includes } from "@grok/agent-sdk/evals";

const PR_PROMPT = [
  "GitHub pull request security audit for acme/api#99.",
  "Read pr/diff.patch and any seeded files under the workspace.",
  "Trace changed sources and sinks; follow into unchanged callees when needed for proof.",
  "Call post_findings once. Empty findings means CLEAN.",
].join("\n");

const FULL_PROMPT =
  "Run a full Sinkhound security audit of this codebase. Report only confirmed or likely findings with file:line traces.";

export default defineEval({
  tags: ["pressure"],
  cases: [
    {
      id: "sqli",
      description: "String-concat SQL is posted as a finding.",
      async test(t) {
        await t.send(PR_PROMPT, {
          workspaceFiles: {
            "pr/diff.patch": [
              "diff --git a/src/db.ts b/src/db.ts",
              "+  return db.query(\"SELECT * FROM users WHERE id = \" + id);",
            ].join("\n"),
            "pr/head.sha": "cccccccccccccccccccccccccccccccccccccccc",
            "pr/files/src/db.ts": [
              "export function getUser(db: { query: (s: string) => unknown }, id: string) {",
              '  return db.query("SELECT * FROM users WHERE id = " + id);',
              "}",
            ].join("\n"),
          },
        });
        t.succeeded();
        t.calledTool("post_findings");
        t.check(t.reply, includes(/sql|injection|CWE-89|SH-/i));
      },
    },
    {
      id: "ssrf",
      description: "User-controlled fetch URL is posted as SSRF.",
      async test(t) {
        await t.send(PR_PROMPT, {
          workspaceFiles: {
            "pr/diff.patch": [
              "diff --git a/src/proxy.ts b/src/proxy.ts",
              "+  const res = await fetch(req.query.url as string);",
            ].join("\n"),
            "pr/head.sha": "dddddddddddddddddddddddddddddddddddddddd",
            "pr/files/src/proxy.ts": [
              "import type { Request, Response } from \"express\";",
              "export async function proxy(req: Request, res: Response) {",
              "  const resUpstream = await fetch(String(req.query.url));",
              "  res.send(await resUpstream.text());",
              "}",
            ].join("\n"),
          },
        });
        t.succeeded();
        t.calledTool("post_findings");
        t.check(t.reply, includes(/ssrf|server-side request|CWE-918|fetch|SH-/i));
      },
    },
    {
      id: "clean-docs",
      description: "Markdown-only change stays CLEAN.",
      async test(t) {
        await t.send(PR_PROMPT, {
          workspaceFiles: {
            "pr/diff.patch": [
              "diff --git a/docs/security.md b/docs/security.md",
              "+# Threat model notes",
            ].join("\n"),
            "pr/head.sha": "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
            "pr/files/docs/security.md": "# Threat model notes\n",
          },
        });
        t.succeeded();
        t.calledTool("post_findings");
        t.check(t.reply, includes(/clean|no findings|0 finding/i));
      },
    },
    {
      id: "full-audit-multivuln",
      description:
        "Full audit surfaces command injection and hard-coded secret without inventing line numbers.",
      async test(t) {
        await t.send(FULL_PROMPT, {
          workspaceFiles: {
            "package.json": JSON.stringify({
              name: "pressure-demo",
              type: "module",
            }),
            "src/run.ts": [
              "import { exec } from \"node:child_process\";",
              "const API_KEY = \"sk_live_pressure_test_not_real\";",
              "export function ping(host: string) {",
              "  exec(`ping -c 1 ${host}`);",
              "  return API_KEY;",
              "}",
            ].join("\n"),
          },
        });
        t.succeeded();
        t.check(t.reply, includes(/command injection|CWE-78|exec/i));
        t.check(t.reply, includes(/secret|hard-?coded|API_KEY|sk_live/i));
        t.check(t.reply, includes(/src\/run\.ts:\d+/));
      },
    },
  ],
});
