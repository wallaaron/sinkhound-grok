#!/usr/bin/env node
/**
 * Claude-comparable Juice Shop blind audit runner for Sinkhound Grok.
 *
 * 1) Materializes a workspace from a Juice Shop checkout (no answer key).
 * 2) If Cursor credentials exist, runs `agent-sdk run` with a blind prompt.
 * 3) Scores the report with scripts/score-juice-shop-report.mjs.
 *
 * Usage:
 *   JUICE_SHOP_ROOT=/path/to/juice-shop node scripts/juice-shop-blind-audit.mjs
 *
 * Without credentials, materializes the workspace and exits 0 after printing
 * how to run the model turn locally.
 */
import { spawn } from "node:child_process";
import {
  cpSync,
  existsSync,
  mkdirSync,
  rmSync,
  writeFileSync,
  readFileSync,
} from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const juice = process.env.JUICE_SHOP_ROOT ?? "/agent/repos/juice-shop";
const outDir = join(root, "fixtures/juice-shop/scoring");
const workspace = join(outDir, "blind-workspace");
const reportPath = join(outDir, "grok-agent-blind-report.md");

const COPY = ["routes", "lib", "models", "server.ts", "app.ts", "package.json"];

function run(cmd, args, timeoutMs = 600_000) {
  return new Promise((resolve) => {
    const child = spawn(cmd, args, {
      cwd: root,
      env: process.env,
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (d) => {
      stdout += d;
    });
    child.stderr.on("data", (d) => {
      stderr += d;
    });
    const t = setTimeout(() => {
      child.kill("SIGKILL");
      resolve({ code: 124, stdout, stderr: stderr + "\n[timeout]" });
    }, timeoutMs);
    child.on("close", (code) => {
      clearTimeout(t);
      resolve({ code: code ?? 1, stdout, stderr });
    });
  });
}

if (!existsSync(juice)) {
  console.error(`Juice Shop not found at ${juice}`);
  process.exit(1);
}

rmSync(workspace, { recursive: true, force: true });
mkdirSync(workspace, { recursive: true });
for (const name of COPY) {
  const src = join(juice, name);
  if (!existsSync(src)) continue;
  cpSync(src, join(workspace, name), { recursive: true });
}
console.log(`Materialized blind workspace → ${workspace}`);
console.log("(Answer key intentionally NOT copied.)");

const prompt = [
  "You are Sinkhound. Run a full security audit of this OWASP Juice Shop backend workspace.",
  "Report only confirmed or likely findings with file:line traces, Deep Pass, and Crypto Exposure Inventory.",
  "Do not look for challenge names or CTF flags — audit the code.",
].join(" ");

const who = await run("npx", [
  "--yes",
  "@grok/agent-sdk@0.7.4",
  "whoami",
  "--json",
]);
const signedIn = who.code === 0 && !/Not signed in|unauthenticated/i.test(who.stdout + who.stderr);

if (!signedIn) {
  writeFileSync(
    join(outDir, "HOW-TO-RUN-BLIND-AUDIT.md"),
    `# Blind Juice Shop audit (Grok agent)

Workspace ready at \`fixtures/juice-shop/scoring/blind-workspace\`.

\`\`\`bash
npx @grok/agent-sdk login
# Point a playground session at the blind-workspace files, or:
npx @grok/agent-sdk serve --dir . --mode single --dev
# Then in playground, attach/upload blind-workspace and ask:
# ${prompt}
\`\`\`

Score a saved report:

\`\`\`bash
node scripts/score-juice-shop-report.mjs path/to/report.md
\`\`\`
`,
  );
  console.log("No Cursor API credential in this environment.");
  console.log("Wrote fixtures/juice-shop/scoring/HOW-TO-RUN-BLIND-AUDIT.md");
  console.log("Blind subagent / local login required for the model half.");
  process.exit(0);
}

console.log("Credentials detected — running agent-sdk run (this can take a while)…");
const result = await run(
  "npx",
  [
    "--yes",
    "@grok/agent-sdk@0.7.4",
    "run",
    "--dir",
    ".",
    "--message",
    prompt,
    "--json",
    "--timeout-ms",
    "600000",
  ],
  620_000,
);

writeFileSync(join(outDir, "grok-agent-blind-run.json"), result.stdout || "{}");
if (result.code !== 0) {
  console.error(result.stderr || result.stdout);
  process.exit(result.code);
}

try {
  const parsed = JSON.parse(result.stdout);
  const reply =
    parsed.reply ??
    parsed.trajectory?.filter?.((e) => e.type === "assistant")?.at?.(-1)?.text ??
    result.stdout;
  writeFileSync(reportPath, typeof reply === "string" ? reply : JSON.stringify(reply, null, 2));
  console.log(`Wrote ${reportPath}`);
} catch {
  writeFileSync(reportPath, result.stdout);
}

const score = await run("node", [
  "scripts/score-juice-shop-report.mjs",
  reportPath,
]);
console.log(score.stdout);
process.exit(score.code);
