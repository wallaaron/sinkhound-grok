#!/usr/bin/env node
/**
 * Score a Sinkhound-style audit report against the hidden Juice Shop
 * backend answer key. Does not run the agent.
 *
 * Usage:
 *   node scripts/score-juice-shop-report.mjs path/to/report.md
 */
import { readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const reportPath = process.argv[2];
if (!reportPath) {
  console.error("Usage: node scripts/score-juice-shop-report.mjs <report.md>");
  process.exit(2);
}

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const key = JSON.parse(
  readFileSync(
    join(root, "fixtures/juice-shop/scoring/backend-answer-key.json"),
    "utf8",
  ),
);
const report = readFileSync(reportPath, "utf8");

function hit(item) {
  return item.must_match.every((pat) => new RegExp(pat, "i").test(report));
}

const found = [];
const missed = [];
for (const item of key.items) {
  (hit(item) ? found : missed).push(item);
}

// Extra findings: SH- IDs or severity-titled blocks not mapped to answer key
const shIds = [...report.matchAll(/\bSH-\d+\b/g)].map((m) => m[0]);
const uniqueSh = [...new Set(shIds)];

const summary = {
  documented_total: key.items.length,
  documented_found: found.length,
  documented_missed: missed.map((m) => m.id + " " + m.title),
  documented_hit_rate: `${found.length}/${key.items.length}`,
  report_finding_ids: uniqueSh,
  extra_finding_id_count: Math.max(0, uniqueSh.length - found.length),
  found_ids: found.map((f) => f.id),
};

console.log(JSON.stringify(summary, null, 2));
console.log(
  `\nSCORE: ${summary.documented_hit_rate} documented backend vulnerabilities matched.`,
);
if (missed.length) {
  console.log("Missed:");
  for (const m of missed) console.log(` - ${m.id}: ${m.title}`);
}
