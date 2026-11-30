import { defineEval, includes } from "@grok/agent-sdk/evals";

const OPENED = [
  "GitHub pull request security audit for acme/api#12.",
  "Read pr/diff.patch and any seeded files under the workspace.",
  "Trace changed sources and sinks; follow into unchanged callees when needed for proof.",
  "Call post_findings once. Empty findings means CLEAN.",
].join("\n");

const XSS_FILE = [
  "import type { Request, Response } from \"express\";",
  "",
  "export function search(req: Request, res: Response) {",
  "  const q = String(req.query.q ?? \"\");",
  "  res.send(`<h1>Results for ${q}</h1>`);",
  "}",
].join("\n");

const CLEAN_FILE = [
  "# API",
  "",
  "Public documentation for the search endpoint.",
].join("\n");

export default defineEval({
  tags: ["smoke"],
  cases: [
    {
      id: "xss",
      description: "Unescaped query reflection is posted as a finding.",
      async test(t) {
        await t.send(OPENED, {
          workspaceFiles: {
            "pr/diff.patch": [
              "diff --git a/app/routes/search.ts b/app/routes/search.ts",
              "+  res.send(`<h1>Results for ${q}</h1>`);",
            ].join("\n"),
            "pr/head.sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "pr/files/app/routes/search.ts": XSS_FILE,
          },
        });
        t.succeeded();
        t.calledTool("post_findings");
        t.check(t.reply, includes(/xss|cross-site|injection|finding|SH-/i));
      },
    },
    {
      id: "clean",
      description: "A docs-only change is posted as clean.",
      async test(t) {
        await t.send(OPENED, {
          workspaceFiles: {
            "pr/diff.patch": [
              "diff --git a/README.md b/README.md",
              "+# API",
            ].join("\n"),
            "pr/head.sha": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "pr/files/README.md": CLEAN_FILE,
          },
        });
        t.succeeded();
        t.calledTool("post_findings");
        t.check(t.reply, includes(/clean|no findings|no vulnerabilities|0 finding/i));
      },
    },
  ],
});
