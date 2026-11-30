import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { parseGitHubPrContinuationKey } from "@grok/agent-sdk/channels/github";
import { defineTool } from "@grok/agent-sdk/tools";
import { z } from "zod";

const SHA = /^[0-9a-f]{40}$/i;

const finding = z.object({
  id: z
    .string()
    .min(1)
    .max(32)
    .describe("Stable id such as SH-001."),
  severity: z.enum(["critical", "high", "medium", "low"]),
  confidence: z.enum(["confirmed", "likely"]),
  cwe: z.string().min(1).max(32).describe("CWE id, for example CWE-79."),
  file: z.string().min(1).max(240),
  line: z.number().int().positive(),
  title: z.string().min(1).max(160),
  detail: z
    .string()
    .min(1)
    .max(480)
    .describe("One or two sentences: impact and concrete fix."),
  trace: z
    .string()
    .min(1)
    .max(600)
    .describe("Compact source→sink hops as file:line → file:line."),
});

type Finding = z.infer<typeof finding>;

export default defineTool({
  description:
    "Post the Sinkhound security audit on this session's pull request. Call once. Empty findings = CLEAN.",
  effect: "idempotent",
  inputSchema: z.object({
    findings: z
      .array(finding)
      .describe("Confirmed or likely issues. Empty for CLEAN."),
    summary: z
      .string()
      .max(400)
      .optional()
      .describe("Optional one-paragraph executive summary."),
  }),
  async execute({ findings, summary }, ctx) {
    if (ctx.session.purpose === "eval") {
      return { posted: false, reason: "eval", count: findings.length };
    }
    const ref = parseGitHubPrContinuationKey(ctx.session.continuationKey ?? "");
    if (ref === undefined) {
      throw new Error("post_findings requires a GitHub pull request session");
    }
    const headSha = (
      await readFile(join(ctx.workspaceDir, "pr/head.sha"), "utf8")
    ).trim();
    if (!SHA.test(headSha)) {
      throw new Error("missing pr/head.sha");
    }
    const octokit = await ctx.host.github.getOctokit();
    const response = await octokit.rest.pulls.createReview({
      owner: ref.owner,
      repo: ref.repo,
      pull_number: ref.number,
      commit_id: headSha,
      body: reviewBody(findings, summary),
      event: "COMMENT",
    });
    return {
      posted: true,
      pr: `${ref.owner}/${ref.repo}#${ref.number}`,
      url: response.data.html_url,
      count: findings.length,
      verdict: findings.length === 0 ? "CLEAN" : "FINDINGS",
    };
  },
});

function flatten(value: string): string {
  return value.replace(/\s+/g, " ").trim();
}

function reviewBody(findings: Finding[], summary?: string): string {
  const verdict = findings.length === 0 ? "CLEAN" : "FINDINGS";
  const lines = [
    "## Sinkhound security audit",
    "",
    `**Verdict:** ${verdict}`,
    `**Findings:** ${findings.length}`,
  ];
  if (summary) {
    lines.push("", flatten(summary));
  }
  for (const item of findings) {
    lines.push(
      "",
      `### ${flatten(item.id)}: ${flatten(item.title)}`,
      `- **Severity:** ${item.severity} · **Confidence:** ${item.confidence} · **${flatten(item.cwe)}**`,
      `- **Location:** \`${flatten(item.file)}:${item.line}\``,
      `- **Trace:** ${flatten(item.trace)}`,
      `- ${flatten(item.detail)}`,
    );
  }
  if (findings.length === 0) {
    lines.push("", "No confirmed or likely exploitable issues in the audited surface.");
  }
  lines.push(
    "",
    "_Read-only static analysis. Not a substitute for a penetration test._",
  );
  return lines.join("\n");
}
