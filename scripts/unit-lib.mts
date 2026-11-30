import assert from "node:assert/strict";
import { flatten, reviewBody } from "../bot/lib/review-body.ts";
import { REPOS, watches } from "../bot/lib/repos.ts";

const clean = reviewBody([]);
assert.match(clean, /\*\*Verdict:\*\* CLEAN/);
assert.match(clean, /\*\*Findings:\*\* 0/);
assert.match(clean, /No confirmed or likely exploitable issues/);

const dirty = reviewBody(
  [
    {
      id: "SH-001",
      severity: "high",
      confidence: "confirmed",
      cwe: "CWE-79",
      file: "app/routes/search.ts",
      line: 12,
      title: "Reflected XSS",
      detail:
        "Query is reflected into HTML without encoding. Escape or use a template.",
      trace: "search.ts:10 → search.ts:12",
    },
  ],
  "One high-severity XSS in search.",
);
assert.match(dirty, /\*\*Verdict:\*\* FINDINGS/);
assert.match(dirty, /### SH-001: Reflected XSS/);
assert.match(dirty, /`app\/routes\/search\.ts:12`/);
assert.match(dirty, /CWE-79/);
assert.equal(flatten("  a \n b  "), "a b");

assert.ok(REPOS.length >= 1);
assert.equal(watches(REPOS[0]!), true);
assert.equal(watches(REPOS[0]!.toUpperCase()), true);
assert.equal(watches("acme/not-watched"), false);

console.log("unit-lib ok");
