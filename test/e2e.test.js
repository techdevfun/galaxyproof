import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const repoRoot = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const cli = path.join(repoRoot, "dist", "cli.js");
const examples = path.join(repoRoot, "examples");

function run(args, options = {}) {
  return spawnSync(process.execPath, [cli, ...args], {
    encoding: "utf8",
    ...options,
  });
}

test("cli help and version", () => {
  const help = run(["--help"]);
  assert.equal(help.status, 0);
  assert.match(help.stdout, /inventory/);
  assert.match(help.stdout, /DENY \(exit 2\)/);
  const version = run(["--version"]);
  assert.equal(version.stdout.trim(), "0.1.0");
});

test("cli usage error exits 64, not a verdict code", () => {
  const result = run(["check", "--root", examples]);
  assert.equal(result.status, 64);
});

test("example tree: inventory, lock to temp, check PASS", (t) => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "galaxyproof-e2e-"));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
  const inv = run([
    "inventory",
    "--root", examples,
    "--requirements", path.join(examples, "requirements.yml"),
  ]);
  assert.equal(inv.status, 0, inv.stderr);
  assert.match(inv.stdout, /collection acme\.web 1\.4\.2 chain=ok/);
  assert.match(inv.stdout, /role webserver/);
  assert.match(inv.stdout, /pin=exact/);

  const lockFile = path.join(tmp, "galaxyproof.lock.json");
  const lock = run(["lock", "--root", examples, "--out", lockFile]);
  assert.equal(lock.status, 0, lock.stderr);
  const again = run(["lock", "--root", examples, "--out", lockFile]);
  assert.equal(again.status, 64);
  assert.match(again.stderr, /refusing to overwrite/);

  const receiptFile = path.join(tmp, "receipt.json");
  const result = run([
    "check",
    "--root", examples,
    "--lock", lockFile,
    "--requirements", path.join(examples, "requirements.yml"),
    "--out", receiptFile,
  ]);
  assert.equal(result.status, 0, result.stdout + result.stderr);
  assert.match(result.stdout, /check: PASS/);
  const receipt = JSON.parse(fs.readFileSync(receiptFile, "utf8"));
  assert.equal(receipt.verdict, "PASS");
  assert.match(receipt.lock_sha256, /^[0-9a-f]{64}$/);
  assert.ok(!JSON.stringify(receipt).includes("Example task"), "no file contents in receipt");
});

test("shipped example lock checks PASS", () => {
  const result = run([
    "check",
    "--root", examples,
    "--lock", path.join(examples, "galaxyproof.lock.json"),
    "--requirements", path.join(examples, "requirements.yml"),
  ]);
  assert.equal(result.status, 0, result.stdout);
});

test("check --json emits the receipt shape", () => {
  const result = run([
    "check",
    "--root", examples,
    "--lock", path.join(examples, "galaxyproof.lock.json"),
    "--json",
  ]);
  assert.equal(result.status, 0);
  const parsed = JSON.parse(result.stdout);
  assert.equal(parsed.tool, "galaxyproof");
  assert.equal(parsed.exit_code, 0);
  assert.ok(Array.isArray(parsed.items));
});

test("replay shows DENY naming the file, then PASS, then REVIEW", () => {
  const result = run(["replay"]);
  assert.equal(result.status, 0, result.stdout + result.stderr);
  assert.match(result.stdout, /verdict: DENY \(exit 2\)/);
  assert.match(result.stdout, /tasks\/extra\.yml/);
  assert.match(result.stdout, /verdict: PASS \(exit 0\)/);
  assert.match(result.stdout, /verdict: REVIEW \(exit 1\)/);
});

test("explain topics print with caveats", () => {
  for (const topic of ["incident", "verify", "lock"]) {
    const result = run(["explain", topic]);
    assert.equal(result.status, 0);
    assert.match(result.stdout, /checked 2026-12-29/);
  }
  assert.equal(run(["explain", "bogus"]).status, 64);
});

test("preflight passes on the repo and catches a planted violation", (t) => {
  const script = path.join(repoRoot, "scripts", "preflight.js");
  const clean = spawnSync(process.execPath, [script], { encoding: "utf8" });
  assert.equal(clean.status, 0, clean.stdout + clean.stderr);

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "galaxyproof-preflight-"));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
  const emDash = String.fromCharCode(0x2014);
  fs.writeFileSync(path.join(tmp, "bad.md"), `a dash ${emDash} here\n`);
  const dirty = spawnSync(process.execPath, [script, tmp], { encoding: "utf8" });
  assert.equal(dirty.status, 1);
  assert.match(dirty.stdout + dirty.stderr, /bad\.md/);
});

test("mcp stdio handshake, tools list and check call", async () => {
  const child = spawn(process.execPath, [cli, "mcp"], {
    stdio: ["pipe", "pipe", "pipe"],
  });
  const lines = [];
  child.stdout.setEncoding("utf8");
  child.stdout.on("data", (chunk) => {
    for (const line of chunk.split("\n")) if (line.trim()) lines.push(JSON.parse(line));
  });
  const send = (obj) => child.stdin.write(JSON.stringify(obj) + "\n");
  send({
    jsonrpc: "2.0",
    id: 1,
    method: "initialize",
    params: { protocolVersion: "2024-11-05", capabilities: {}, clientInfo: { name: "test", version: "0" } },
  });
  send({ jsonrpc: "2.0", method: "notifications/initialized" });
  send({ jsonrpc: "2.0", id: 2, method: "tools/list" });
  send({
    jsonrpc: "2.0",
    id: 3,
    method: "tools/call",
    params: {
      name: "check",
      arguments: { root: examples, lock: path.join(examples, "galaxyproof.lock.json") },
    },
  });
  send({
    jsonrpc: "2.0",
    id: 4,
    method: "tools/call",
    params: { name: "lock", arguments: { root: examples } },
  });
  await new Promise((resolve) => setTimeout(resolve, 800));
  child.stdin.end();
  child.kill();

  const byId = new Map(lines.map((l) => [l.id, l]));
  assert.equal(byId.get(1).result.serverInfo.name, "galaxyproof");
  const toolNames = byId.get(2).result.tools.map((tool) => tool.name);
  assert.deepEqual(toolNames.sort(), ["check", "explain", "inventory", "lock"]);
  const checkResult = JSON.parse(byId.get(3).result.content[0].text);
  assert.equal(checkResult.verdict, "PASS");
  assert.equal(byId.get(4).result.isError, true, "lock without explicit out must fail");
  assert.match(byId.get(4).result.content[0].text, /explicit out path/);
});
