#!/usr/bin/env node
/**
 * Credential-free oracle: Juice Shop fixtures still contain the known
 * vulnerable patterns Sinkhound is expected to find.
 */
import { readFileSync, existsSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const fixture = join(root, "fixtures/juice-shop");
const clone = process.env.JUICE_SHOP_ROOT ?? "/agent/repos/juice-shop";

const checks = [
  {
    rel: "routes/login.ts",
    re: /sequelize\.query\(`SELECT \* FROM Users WHERE email = '\$\{req\.body\.email/,
    label: "login SQLi string interpolation",
  },
  {
    rel: "routes/search.ts",
    re: /sequelize\.query\(`SELECT \* FROM Products WHERE \(\(name LIKE '%\$\{criteria\}%'/,
    label: "search UNION SQLi",
  },
  {
    rel: "routes/fileServer.ts",
    re: /cutOffPoisonNullByte|sendFile\(path\.resolve\('ftp\/'/,
    label: "ftp poison-null / sendFile",
  },
  {
    rel: "routes/redirect.ts",
    re: /res\.redirect\(toUrl\)/,
    label: "open redirect",
  },
  {
    rel: "routes/userProfile.ts",
    re: /username = eval\(code\)/,
    label: "profile SSTI eval",
  },
  {
    rel: "lib/insecurity.redacted.ts",
    re: /createHash\('md5'\)|algorithm: 'RS256'|BEGIN RSA PRIVATE KEY/,
    label: "weak crypto / RSA JWT patterns",
  },
  {
    rel: "frontend/search-result.component.ts",
    re: /bypassSecurityTrustHtml/,
    label: "Angular XSS bypass",
  },
];

const failures = [];

function read(rel) {
  const path = join(fixture, rel);
  if (!existsSync(path)) {
    failures.push(`missing fixture ${rel}`);
    return "";
  }
  return readFileSync(path, "utf8");
}

console.log("== juice-shop fixture oracle ==");
for (const c of checks) {
  const body = read(c.rel);
  if (body && !c.re.test(body)) {
    failures.push(`pattern missing: ${c.label} (${c.rel})`);
  } else if (body) {
    console.log(`  ok  ${c.label}`);
  }
}

// Optional: confirm live Juice Shop clone still matches login/search lines.
if (existsSync(join(clone, "routes/login.ts"))) {
  console.log(`== live clone oracle (${clone}) ==`);
  const login = readFileSync(join(clone, "routes/login.ts"), "utf8");
  const search = readFileSync(join(clone, "routes/search.ts"), "utf8");
  if (!/req\.body\.email/.test(login) || !/sequelize\.query/.test(login)) {
    failures.push("clone login.ts no longer looks injectable");
  } else {
    console.log("  ok  clone login.ts still injectable");
  }
  if (!/criteria/.test(search) || !/sequelize\.query/.test(search)) {
    failures.push("clone search.ts no longer looks injectable");
  } else {
    console.log("  ok  clone search.ts still injectable");
  }
} else {
  console.log(`(no live clone at ${clone}; fixture-only)`);
}

if (failures.length) {
  console.error("JUICE SHOP ORACLE FAILED:");
  for (const f of failures) console.error(` - ${f}`);
  process.exit(1);
}
console.log("juice-shop oracle ok");
