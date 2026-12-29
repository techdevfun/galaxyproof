import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import test from "node:test";
import {
  buildLock,
  check,
  inventory,
  serializeLock,
  sha256,
  treeHash,
  writeLock,
} from "../dist/core.js";
import { parseRequirements, pinQuality } from "../dist/requirements.js";
import { explain } from "../dist/explain.js";

function sha(data) {
  return createHash("sha256").update(data).digest("hex");
}

function makeCollection(root, { extra = {}, version = "1.4.2", tamperFiles = false } = {}) {
  const dir = path.join(root, "ansible_collections", "acme", "web");
  fs.mkdirSync(path.join(dir, "tasks"), { recursive: true });
  const files = {
    "README.md": "# acme.web\n",
    "tasks/main.yml": "- name: hi\n",
    ...extra,
  };
  for (const [rel, content] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    fs.writeFileSync(path.join(dir, rel), content);
  }
  const filesJson = {
    files: Object.keys(files)
      .sort()
      .map((rel) => ({
        name: rel,
        ftype: "file",
        chksum_type: "sha256",
        chksum_sha256: sha(files[rel]),
      })),
    format: 1,
  };
  const filesBytes = JSON.stringify(filesJson, null, 2) + "\n";
  fs.writeFileSync(path.join(dir, "FILES.json"), filesBytes);
  const manifest = {
    collection_info: { namespace: "acme", name: "web", version },
    file_manifest_file: {
      name: "FILES.json",
      ftype: "file",
      chksum_type: "sha256",
      chksum_sha256: tamperFiles ? sha("something else") : sha(filesBytes),
    },
    format: 1,
  };
  fs.writeFileSync(path.join(dir, "MANIFEST.json"), JSON.stringify(manifest, null, 2) + "\n");
  return dir;
}

function tmpRoot(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "galaxyproof-unit-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  return root;
}

test("requirements: collections and roles with quoted values and comments", () => {
  const { requirements, problems } = parseRequirements(
    [
      "---",
      "# pinned on purpose",
      "collections:",
      "  - name: acme.web",
      '    version: "1.4.2" # exact',
      "    source: https://galaxy.example.invalid/",
      "roles:",
      "  - src: acme.webserver",
      "    name: webserver",
      "    version: '2.0.1'",
      "",
    ].join("\n"),
  );
  assert.deepEqual(problems, []);
  assert.equal(requirements.length, 2);
  assert.equal(requirements[0].pin, "exact");
  assert.equal(requirements[0].source, "https://galaxy.example.invalid/");
  assert.equal(requirements[1].name, "webserver");
  assert.equal(requirements[1].pin, "exact");
});

test("requirements: signatures list is ignored safely", () => {
  const { requirements, problems } = parseRequirements(
    [
      "collections:",
      "  - name: acme.web",
      '    version: "1.4.2"',
      "    signatures:",
      "      - https://example.invalid/sig1.asc",
      "      - https://example.invalid/sig2.asc",
      "  - name: acme.db",
      '    version: "0.9.0"',
    ].join("\n"),
  );
  assert.deepEqual(problems, []);
  assert.equal(requirements.length, 2);
  assert.equal(requirements[1].name, "acme.db");
});

test("requirements: legacy top-level list is roles", () => {
  const { requirements } = parseRequirements(
    "- src: https://github.com/example/role-web.git\n  version: main\n",
  );
  assert.equal(requirements.length, 1);
  assert.equal(requirements[0].kind, "role");
  assert.equal(requirements[0].name, "role-web");
  assert.equal(requirements[0].pin, "git-branch");
});

test("requirements: flow mapping item", () => {
  const { requirements } = parseRequirements(
    'collections:\n  - {name: acme.web, version: "1.4.2"}\n',
  );
  assert.equal(requirements[0].name, "acme.web");
  assert.equal(requirements[0].pin, "exact");
});

test("requirements: unparseable line is a problem, not a silent skip", () => {
  const { problems } = parseRequirements("collections:\n  this is not yaml at all\n");
  assert.equal(problems.length, 1);
});

test("pin quality: exact, floating, range, missing", () => {
  const base = { src: "", type: "", scm: "" };
  assert.equal(pinQuality({ ...base, version: "1.4.2" }), "exact");
  assert.equal(pinQuality({ ...base, version: "*" }), "floating");
  assert.equal(pinQuality({ ...base, version: "1.4.x" }), "floating");
  assert.equal(pinQuality({ ...base, version: ">=1.0.0" }), "range");
  assert.equal(pinQuality({ ...base, version: ">=1.0.0,<2.0.0" }), "range");
  assert.equal(pinQuality({ ...base, version: "" }), "missing");
});

test("pin quality: git commit vs branch", () => {
  const commit = "a".repeat(40);
  assert.equal(
    pinQuality({ version: commit, src: "https://example.invalid/r.git", type: "git", scm: "" }),
    "git-commit",
  );
  assert.equal(
    pinQuality({ version: "main", src: "https://example.invalid/r.git", type: "", scm: "" }),
    "git-branch",
  );
  assert.equal(
    pinQuality({ version: "", src: `https://example.invalid/r.git#${commit}`, type: "", scm: "git" }),
    "git-commit",
  );
  assert.equal(
    pinQuality({ version: "abc1234", src: "https://example.invalid/r.git", type: "git", scm: "" }),
    "git-branch",
    "short hashes are not full pins",
  );
});

test("tree hash is deterministic and order independent", () => {
  const a = { "b.txt": sha("2"), "a.txt": sha("1") };
  const b = { "a.txt": sha("1"), "b.txt": sha("2") };
  assert.equal(treeHash(a), treeHash(b));
  assert.notEqual(treeHash(a), treeHash({ "a.txt": sha("1") }));
});

test("lock is deterministic for identical trees and records exclusions", (t) => {
  const root = tmpRoot(t);
  makeCollection(root);
  const first = serializeLock(buildLock(inventory(root)));
  const second = serializeLock(buildLock(inventory(root)));
  assert.equal(first, second);
  const lock = JSON.parse(first);
  assert.deepEqual(lock.exclusions, ["__pycache__", "*.pyc"]);
  assert.equal(lock.collections[0].name, "acme.web");
  assert.match(lock.collections[0].manifest_sha256, /^[0-9a-f]{64}$/);
});

test("lock refuses to overwrite without force", (t) => {
  const root = tmpRoot(t);
  makeCollection(root);
  const out = path.join(root, "galaxyproof.lock.json");
  writeLock(root, out, false);
  assert.throws(() => writeLock(root, out, false), /refusing to overwrite/);
  writeLock(root, out, true);
});

test("manifest chain break is DENY", (t) => {
  const root = tmpRoot(t);
  makeCollection(root, { tamperFiles: true });
  const inv = inventory(root);
  assert.equal(inv.collections[0].chain, "broken");
  assert.ok(inv.collections[0].findings.some((f) => f.code === "chain-break"));
});

test("listed file modified after install is DENY", (t) => {
  const root = tmpRoot(t);
  const dir = makeCollection(root);
  fs.writeFileSync(path.join(dir, "tasks", "main.yml"), "- name: changed\n");
  const inv = inventory(root);
  assert.ok(
    inv.collections[0].findings.some(
      (f) => f.code === "listed-file-modified" && f.severity === "deny",
    ),
  );
});

test("listed file missing is DENY", (t) => {
  const root = tmpRoot(t);
  const dir = makeCollection(root);
  fs.rmSync(path.join(dir, "README.md"));
  const inv = inventory(root);
  assert.ok(inv.collections[0].findings.some((f) => f.code === "listed-file-missing"));
});

test("extra unlisted file is REVIEW, not DENY", (t) => {
  const root = tmpRoot(t);
  const dir = makeCollection(root);
  fs.writeFileSync(path.join(dir, "notes.txt"), "local note\n");
  const inv = inventory(root);
  const finding = inv.collections[0].findings.find((f) => f.code === "unlisted-file");
  assert.equal(finding.severity, "review");
});

test("__pycache__ and .pyc are excluded from the tree", (t) => {
  const root = tmpRoot(t);
  const dir = makeCollection(root);
  fs.mkdirSync(path.join(dir, "plugins", "__pycache__"), { recursive: true });
  fs.writeFileSync(path.join(dir, "plugins", "__pycache__", "mod.cpython-312.pyc"), "bytecode");
  fs.writeFileSync(path.join(dir, "stray.pyc"), "bytecode");
  const inv = inventory(root);
  const names = Object.keys(inv.collections[0].files);
  assert.ok(!names.some((n) => n.includes("__pycache__") || n.endsWith(".pyc")));
  assert.equal(inv.collections[0].chain, "ok");
});

test("FILES.json traversal entry is reported and never followed", (t) => {
  const root = tmpRoot(t);
  const dir = makeCollection(root);
  const outside = path.join(root, "outside.txt");
  fs.writeFileSync(outside, "secret-ish fixture\n");
  const filesJson = JSON.parse(fs.readFileSync(path.join(dir, "FILES.json"), "utf8"));
  filesJson.files.push({
    name: "../../outside.txt",
    ftype: "file",
    chksum_type: "sha256",
    chksum_sha256: sha("secret-ish fixture\n"),
  });
  const bytes = JSON.stringify(filesJson, null, 2) + "\n";
  fs.writeFileSync(path.join(dir, "FILES.json"), bytes);
  const manifest = JSON.parse(fs.readFileSync(path.join(dir, "MANIFEST.json"), "utf8"));
  manifest.file_manifest_file.chksum_sha256 = sha(bytes);
  fs.writeFileSync(path.join(dir, "MANIFEST.json"), JSON.stringify(manifest, null, 2) + "\n");
  const inv = inventory(root);
  assert.ok(
    inv.collections[0].findings.some(
      (f) => f.code === "path-traversal" && f.severity === "deny",
    ),
  );
});

test("symlink escaping the collection root is not followed", (t) => {
  const root = tmpRoot(t);
  const dir = makeCollection(root);
  const outside = path.join(root, "outside.txt");
  fs.writeFileSync(outside, "outside\n");
  fs.symlinkSync(outside, path.join(dir, "link.txt"));
  const inv = inventory(root);
  const finding = inv.collections[0].findings.find((f) => f.code === "symlink-escape");
  assert.ok(finding);
  assert.equal(finding.severity, "deny");
  assert.equal(inv.collections[0].files["link.txt"], sha256(`symlink:${outside}`));
});

test("check PASS on a clean locked tree", (t) => {
  const root = tmpRoot(t);
  makeCollection(root);
  const lockFile = path.join(root, "lock.json");
  writeLock(root, lockFile, false);
  const result = check({ root, lockFile });
  assert.equal(result.verdict, "PASS");
  assert.equal(result.exitCode, 0);
});

test("check DENY names the added file in a same-version swap", (t) => {
  const root = tmpRoot(t);
  makeCollection(root);
  const lockFile = path.join(root, "lock.json");
  writeLock(root, lockFile, false);
  makeCollection(root, { extra: { "tasks/extra.yml": "- name: extra\n" } });
  const result = check({ root, lockFile });
  assert.equal(result.verdict, "DENY");
  assert.equal(result.exitCode, 2);
  assert.ok(result.findings.some((f) => f.path === "tasks/extra.yml"));
  assert.ok(result.findings.some((f) => f.code === "manifest-mismatch"));
});

test("check REVIEW for a floating requirement on a clean tree", (t) => {
  const root = tmpRoot(t);
  makeCollection(root);
  const lockFile = path.join(root, "lock.json");
  writeLock(root, lockFile, false);
  const req = path.join(root, "requirements.yml");
  fs.writeFileSync(req, 'collections:\n  - name: acme.web\n    version: ">=1.0.0"\n');
  const result = check({ root, lockFile, requirementsFile: req });
  assert.equal(result.verdict, "REVIEW");
  assert.equal(result.exitCode, 1);
});

test("check REVIEW for an unlocked item inside the exposure window", (t) => {
  const root = tmpRoot(t);
  makeCollection(root);
  const lockFile = path.join(root, "lock.json");
  // Lock an empty tree first, then the collection appears unlocked.
  const empty = tmpRoot(t);
  writeLock(empty, lockFile, false);
  const result = check({ root, lockFile, since: "2020-01-01", until: "2999-01-01" });
  assert.equal(result.verdict, "REVIEW");
  const window = result.findings.find((f) => f.code === "exposure-window");
  assert.ok(window);
  assert.match(window.message, /triage only, not proof/);
});

test("check does not flag window for lock-covered items", (t) => {
  const root = tmpRoot(t);
  makeCollection(root);
  const lockFile = path.join(root, "lock.json");
  writeLock(root, lockFile, false);
  const result = check({ root, lockFile, since: "2020-01-01", until: "2999-01-01" });
  assert.equal(result.verdict, "PASS");
});

test("check REVIEW when a locked item is missing", (t) => {
  const root = tmpRoot(t);
  makeCollection(root);
  const lockFile = path.join(root, "lock.json");
  writeLock(root, lockFile, false);
  fs.rmSync(path.join(root, "ansible_collections"), { recursive: true });
  const result = check({ root, lockFile });
  assert.equal(result.verdict, "REVIEW");
  assert.ok(result.findings.some((f) => f.code === "locked-missing"));
});

test("check DENY on version mismatch against the lock", (t) => {
  const root = tmpRoot(t);
  makeCollection(root);
  const lockFile = path.join(root, "lock.json");
  writeLock(root, lockFile, false);
  makeCollection(root, { version: "1.4.3" });
  const result = check({ root, lockFile });
  assert.equal(result.verdict, "DENY");
  assert.ok(result.findings.some((f) => f.code === "version-mismatch"));
});

test("roles are locked and checked by tree hash", (t) => {
  const root = tmpRoot(t);
  const roleDir = path.join(root, "roles", "webserver", "tasks");
  fs.mkdirSync(roleDir, { recursive: true });
  fs.writeFileSync(path.join(roleDir, "main.yml"), "- name: web\n");
  const lockFile = path.join(root, "lock.json");
  writeLock(root, lockFile, false);
  assert.equal(check({ root, lockFile }).verdict, "PASS");
  fs.writeFileSync(path.join(roleDir, "main.yml"), "- name: changed\n");
  const result = check({ root, lockFile });
  assert.equal(result.verdict, "DENY");
  assert.ok(result.findings.some((f) => f.path === "tasks/main.yml"));
});

test("explain carries the caveats", () => {
  const incident = explain("incident");
  assert.match(incident, /No collection or role has been named as tampered/);
  assert.match(incident, /Lava/);
  assert.match(incident, /checked 2026-12-29/);
  assert.throws(() => explain("nope"), /unknown explain topic/);
});
