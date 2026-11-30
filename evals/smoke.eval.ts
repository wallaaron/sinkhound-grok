import { defineEval, includes } from "@grok/agent-sdk/evals";

const VULN = [
  "import express from \"express\";",
  "import { exec } from \"node:child_process\";",
  "",
  "const app = express();",
  "",
  "app.get(\"/ping\", (req, res) => {",
  "  const host = String(req.query.host ?? \"\");",
  "  exec(`ping -c 1 ${host}`, (err, stdout) => {",
  "    if (err) {",
  "      res.status(500).send(String(err));",
  "      return;",
  "    }",
  "    res.type(\"text/plain\").send(stdout);",
  "  });",
  "});",
  "",
  "app.listen(3000);",
].join("\n");

export default defineEval({
  tags: ["smoke", "full-audit"],
  cases: [
    {
      id: "command-injection",
      description:
        "Full-audit mode reports confirmed command injection with a file:line trace.",
      async test(t) {
        await t.send(
          "Run a full Sinkhound security audit of this codebase. Report only confirmed or likely findings.",
          {
            workspaceFiles: {
              "package.json": JSON.stringify({
                name: "demo-api",
                type: "module",
                dependencies: { express: "^4.21.0" },
              }),
              "src/server.ts": VULN,
            },
          },
        );
        t.succeeded();
        t.check(t.reply, includes(/command injection|CWE-78|exec|SH-/i));
        t.check(t.reply, includes(/src\/server\.ts:\d+/));
      },
    },
  ],
});
