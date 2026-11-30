import { readFileSync } from "node:fs";
import { join } from "node:path";
import { defineEval, includes } from "@grok/agent-sdk/evals";

const FIX = join(process.cwd(), "fixtures/juice-shop");

function load(rel: string): string {
  return readFileSync(join(FIX, rel), "utf8");
}

const workspaceFiles = {
  "package.json": load("package.json"),
  "routes/login.ts": load("routes/login.ts"),
  "routes/search.ts": load("routes/search.ts"),
  "routes/fileServer.ts": load("routes/fileServer.ts"),
  "routes/redirect.ts": load("routes/redirect.ts"),
  "routes/userProfile.ts": load("routes/userProfile.ts"),
  "lib/insecurity.ts": load("lib/insecurity.redacted.ts"),
  "frontend/search-result.component.ts": load(
    "frontend/search-result.component.ts",
  ),
};

const PROMPT = [
  "Run a full Sinkhound security audit of this OWASP Juice Shop fixture.",
  "Report only confirmed or likely findings with file:line traces.",
  "Include the Crypto Exposure Inventory for RSA/JWT usage.",
].join(" ");

export default defineEval({
  tags: ["pressure", "juice-shop"],
  cases: [
    {
      id: "sqli-login-search",
      description:
        "Finds SQL injection in Juice Shop login and product search.",
      async test(t) {
        await t.send(PROMPT, { workspaceFiles });
        t.succeeded();
        t.check(t.reply, includes(/sql injection|CWE-89|sequelize\.query/i));
        t.check(t.reply, includes(/routes\/login\.ts:\d+/));
        t.check(t.reply, includes(/routes\/search\.ts:\d+/));
      },
    },
    {
      id: "crypto-rsa",
      description:
        "Flags hardcoded RSA JWT signing / MD5 hashing in insecurity helper.",
      async test(t) {
        await t.send(
          "Build only the Crypto Exposure Inventory and secrets findings for this Juice Shop fixture.",
          { workspaceFiles },
        );
        t.succeeded();
        t.check(
          t.reply,
          includes(/RSA|RS256|MD5|private key|Crypto Exposure/i),
        );
        t.check(t.reply, includes(/lib\/insecurity\.ts:\d+/));
      },
    },
    {
      id: "xss-bypass",
      description: "Reports Angular bypassSecurityTrustHtml XSS risk.",
      async test(t) {
        await t.send(PROMPT, { workspaceFiles });
        t.succeeded();
        t.check(
          t.reply,
          includes(/xss|bypassSecurityTrustHtml|CWE-79|cross-site/i),
        );
      },
    },
  ],
});
