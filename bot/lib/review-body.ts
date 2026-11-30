export type Finding = {
  id: string;
  severity: "critical" | "high" | "medium" | "low";
  confidence: "confirmed" | "likely";
  cwe: string;
  file: string;
  line: number;
  title: string;
  detail: string;
  trace: string;
};

export function flatten(value: string): string {
  return value.replace(/\s+/g, " ").trim();
}

export function reviewBody(findings: Finding[], summary?: string): string {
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
    lines.push(
      "",
      "No confirmed or likely exploitable issues in the audited surface.",
    );
  }
  lines.push(
    "",
    "_Read-only static analysis. Not a substitute for a penetration test._",
  );
  return lines.join("\n");
}
