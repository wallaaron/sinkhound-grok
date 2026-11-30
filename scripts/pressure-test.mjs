#!/usr/bin/env node
/**
 * Credential-free pressure suite for Sinkhound.
 * Model turns / evals need a Cursor API key; everything else must pass here.
 */
import { spawn } from "node:child_process";
import { createServer } from "node:http";
import { setTimeout as sleep } from "node:timers/promises";

const PORT = 3847;
const BASE = `http://127.0.0.1:${PORT}`;
const failures = [];

function assert(cond, msg) {
  if (!cond) failures.push(msg);
}

function section(title) {
  console.log(`\n== ${title} ==`);
}

async function run(cmd, args, opts = {}) {
  return await new Promise((resolve) => {
    const child = spawn(cmd, args, {
      cwd: opts.cwd ?? process.cwd(),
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
    const timer = setTimeout(() => {
      child.kill("SIGKILL");
      resolve({ code: 124, stdout, stderr: stderr + "\n[timeout]" });
    }, opts.timeoutMs ?? 180_000);
    child.on("close", (code) => {
      clearTimeout(timer);
      resolve({ code: code ?? 1, stdout, stderr });
    });
  });
}

async function unitTests() {
  section("unit: review-body + watches");
  const result = await run("npx", ["tsx", "scripts/unit-lib.mts"]);
  assert(result.code === 0, `unit-lib: ${result.stdout}${result.stderr}`);
  console.log(result.stdout.trim() || "ok");
}

async function cliGates() {
  section("cli: validate / tsc / info / eval --list / tool call");
  const validate = await run("npx", [
    "--yes",
    "@grok/agent-sdk@0.7.4",
    "validate",
    "--dir",
    ".",
    "--json",
  ]);
  assert(
    validate.code === 0,
    `validate exit ${validate.code}: ${validate.stderr}`,
  );
  try {
    const v = JSON.parse(validate.stdout);
    assert(v.ok === true, "validate ok");
    assert(
      (v.agents?.[0]?.diagnostics ?? []).length === 0,
      "validate diagnostics empty",
    );
  } catch (e) {
    assert(false, `validate json: ${e}`);
  }

  const tsc = await run("npx", ["tsc", "--noEmit", "-p", "."]);
  assert(tsc.code === 0, `tsc: ${tsc.stdout}${tsc.stderr}`);

  const info = await run("npx", [
    "--yes",
    "@grok/agent-sdk@0.7.4",
    "info",
    "--dir",
    ".",
    "--json",
  ]);
  assert(info.code === 0, `info exit ${info.code}`);
  const infoJson = JSON.parse(info.stdout);
  const agent = infoJson.agents[0];
  assert(agent.slug === "sinkhound-grok", "slug");
  assert(agent.name === "Sinkhound", "name");
  assert(
    agent.skills?.map((s) => s.name).sort().join(",") ===
      "auth-matrix,crypto-inventory,deep-pass",
    "skills",
  );
  assert(
    agent.tools?.some((t) => t.name === "post_findings"),
    "post_findings tool",
  );
  assert(agent.channels?.some((c) => c.id === "github"), "github channel");
  assert(agent.channels?.some((c) => c.id === "http"), "http channel");

  const listed = await run("npx", [
    "--yes",
    "@grok/agent-sdk@0.7.4",
    "eval",
    "--dir",
    ".",
    "--list",
    "--json",
  ]);
  assert(listed.code === 0, `eval list exit ${listed.code}`);
  const cases = JSON.parse(listed.stdout);
  const ids = cases.map((c) => c.id).sort();
  for (const id of [
    "review/xss",
    "review/clean",
    "smoke/command-injection",
    "pressure/sqli",
    "pressure/ssrf",
    "pressure/clean-docs",
    "pressure/full-audit-multivuln",
    "juice-shop/sqli-login-search",
    "juice-shop/crypto-rsa",
    "juice-shop/xss-bypass",
  ]) {
    assert(ids.includes(id), `missing eval ${id}`);
  }

  const tool = await run("npx", [
    "--yes",
    "@grok/agent-sdk@0.7.4",
    "tool",
    "call",
    "post_findings",
    "--dir",
    ".",
    "--input",
    JSON.stringify({ findings: [] }),
    "--json",
  ]);
  assert(tool.code !== 0, "tool call without PR session should fail");
  const toolOut = `${tool.stdout}\n${tool.stderr}`;
  assert(
    /pull request session|GitHub|pr\/head\.sha|unauthenticated|failed|cursorAccount/i.test(
      toolOut,
    ),
    `tool call error shape: ${toolOut.slice(0, 500)}`,
  );
  console.log("cli gates done");
}

async function waitForOk(url, attempts = 60) {
  for (let i = 0; i < attempts; i++) {
    try {
      const res = await fetch(url);
      if (res.ok) return true;
    } catch {
      // retry
    }
    await sleep(250);
  }
  return false;
}

async function servePressure() {
  section("http: serve playground + health + info + webhook");
  const child = spawn(
    "npx",
    [
      "--yes",
      "@grok/agent-sdk@0.7.4",
      "serve",
      "--dir",
      ".",
      "--mode",
      "single",
      "--dev",
      "--port",
      String(PORT),
      "--host",
      "127.0.0.1",
    ],
    { cwd: process.cwd(), stdio: ["ignore", "pipe", "pipe"] },
  );
  let bootLog = "";
  child.stdout.on("data", (d) => {
    bootLog += d;
  });
  child.stderr.on("data", (d) => {
    bootLog += d;
  });

  try {
    const up = await waitForOk(`${BASE}/v1/health`);
    assert(up, `serve did not become healthy\n${bootLog.slice(-2000)}`);
    if (!up) return;

    const infoRes = await fetch(`${BASE}/v1/info`);
    assert(infoRes.ok, `info status ${infoRes.status}`);
    const infoText = await infoRes.text();
    assert(
      infoText.toLowerCase().includes("sinkhound"),
      `info mentions sinkhound: ${infoText.slice(0, 400)}`,
    );

    const gh = await fetch(`${BASE}/v1/channels/github/`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: "{}",
    });
    assert(gh.status < 500, `github webhook status ${gh.status}`);

    const conflict = await new Promise((resolve) => {
      const s = createServer();
      s.once("error", (err) => resolve(err.code));
      s.listen(PORT, "127.0.0.1", () => {
        s.close(() => resolve("LISTENING"));
      });
    });
    assert(conflict === "EADDRINUSE", `expected EADDRINUSE, got ${conflict}`);
    console.log("http pressure done");
  } finally {
    child.kill("SIGTERM");
    await sleep(500);
    try {
      child.kill("SIGKILL");
    } catch {
      // already dead
    }
  }
}

async function modelGateProbe() {
  section("model: run probe");
  const result = await run(
    "npx",
    [
      "--yes",
      "@grok/agent-sdk@0.7.4",
      "run",
      "--dir",
      ".",
      "--message",
      "Ping",
      "--json",
    ],
    { timeoutMs: 60_000 },
  );
  if (result.code === 0) {
    console.log("model credential available — run succeeded");
    assert(result.stdout.length > 0, "run produced output");
  } else {
    const blob = `${result.stdout}\n${result.stderr}`;
    assert(
      /unauthenticated|api key|sign|login|CURSOR_|failed/i.test(blob) ||
        result.code === 5,
      `unexpected run failure: ${blob.slice(0, 500)}`,
    );
    console.log(
      "no model credential (expected in Cloud Agent VM) — auth failure confirmed",
    );
  }
}

async function juiceShopOracle() {
  section("juice-shop: fixture + clone oracle");
  const result = await run("node", ["scripts/juice-shop-oracle.mjs"]);
  assert(
    result.code === 0,
    `juice-shop oracle: ${result.stdout}${result.stderr}`,
  );
  console.log(result.stdout.trim() || "ok");
}

await unitTests();
await juiceShopOracle();
await cliGates();
await servePressure();
await modelGateProbe();

section("result");
if (failures.length) {
  console.error("FAILED:");
  for (const f of failures) console.error(` - ${f}`);
  process.exit(1);
}
console.log("ALL PRESSURE CHECKS PASSED");
