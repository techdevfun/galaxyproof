// Replay: a synthetic same-version swap, end to end, in a temp dir.
//
// The swapped copy carries a regenerated, self-consistent MANIFEST and
// FILES chain, which is exactly the shape offline verify cannot catch.
// The lock can, because the lock lives outside the archive.

import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { check, sha256, writeLock, type CheckResult } from "./core.js";

function writeCollection(dir: string, extraTask: boolean): void {
  fs.rmSync(dir, { recursive: true, force: true });
  fs.mkdirSync(path.join(dir, "tasks"), { recursive: true });
  const files: Record<string, string> = {
    "README.md": "# acme.web\n\nExample collection used by galaxyproof replay.\n",
    "tasks/main.yml": "- name: Say hello\n  ansible.builtin.debug:\n    msg: hello\n",
  };
  if (extraTask) {
    files["tasks/extra.yml"] =
      "- name: Extra task that was never reviewed\n  ansible.builtin.debug:\n    msg: extra\n";
  }
  for (const [rel, content] of Object.entries(files)) {
    fs.writeFileSync(path.join(dir, rel), content);
  }
  const filesJson = {
    files: [
      { name: ".", ftype: "dir", chksum_type: null, chksum_sha256: null },
      ...Object.keys(files)
        .sort()
        .map((rel) => ({
          name: rel,
          ftype: "file",
          chksum_type: "sha256",
          chksum_sha256: sha256(files[rel] as string),
        })),
    ],
    format: 1,
  };
  const filesBytes = JSON.stringify(filesJson, null, 2) + "\n";
  fs.writeFileSync(path.join(dir, "FILES.json"), filesBytes);
  const manifest = {
    collection_info: {
      namespace: "acme",
      name: "web",
      version: "1.4.2",
      authors: ["galaxyproof replay"],
      readme: "README.md",
      tags: [],
      description: "Replay fixture",
      license: ["MIT"],
      license_file: null,
      dependencies: {},
      repository: null,
      documentation: null,
      homepage: null,
      issues: null,
    },
    file_manifest_file: {
      name: "FILES.json",
      ftype: "file",
      chksum_type: "sha256",
      chksum_sha256: sha256(filesBytes),
    },
    format: 1,
  };
  fs.writeFileSync(path.join(dir, "MANIFEST.json"), JSON.stringify(manifest, null, 2) + "\n");
}

export interface ReplayStep {
  label: string;
  result: CheckResult;
}

export function runReplay(log: (line: string) => void): ReplayStep[] {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "galaxyproof-replay-"));
  const steps: ReplayStep[] = [];
  try {
    const collectionDir = path.join(root, "ansible_collections", "acme", "web");
    const lockFile = path.join(root, "galaxyproof.lock.json");
    const exactReq = path.join(root, "requirements.yml");
    const floatingReq = path.join(root, "requirements-floating.yml");
    fs.writeFileSync(
      exactReq,
      "---\ncollections:\n  - name: acme.web\n    version: \"1.4.2\"\n",
    );
    fs.writeFileSync(
      floatingReq,
      "---\ncollections:\n  - name: acme.web\n    version: \">=1.0.0\"\n",
    );

    log("galaxyproof replay: same-version swap, caught by a lock you hold");
    log("");
    writeCollection(collectionDir, false);
    writeLock(root, lockFile, false);
    log("1. Locked acme.web 1.4.2 from a clean copy.");
    log("");

    writeCollection(collectionDir, true);
    const swapped = check({ root, lockFile, requirementsFile: exactReq });
    steps.push({ label: "swap", result: swapped });
    log("2. The registry serves acme.web 1.4.2 again, same version, one");
    log("   extra task file, manifest chain regenerated to match.");
    log(`   check verdict: ${swapped.verdict} (exit ${swapped.exitCode})`);
    for (const f of swapped.findings) log(`   - ${f.message}`);
    log("");

    writeCollection(collectionDir, false);
    const restored = check({ root, lockFile, requirementsFile: exactReq });
    steps.push({ label: "restore", result: restored });
    log("3. Clean copy restored.");
    log(`   check verdict: ${restored.verdict} (exit ${restored.exitCode})`);
    log("");

    const floating = check({ root, lockFile, requirementsFile: floatingReq });
    steps.push({ label: "floating", result: floating });
    log("4. Same clean tree, but requirements.yml floats with >=1.0.0.");
    log(`   check verdict: ${floating.verdict} (exit ${floating.exitCode})`);
    for (const f of floating.findings) log(`   - ${f.message}`);
    log("");
    log("The lock, not the registry, decides. Commit it to your repo.");
    return steps;
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
}

export function replayOk(steps: ReplayStep[]): boolean {
  const byLabel = new Map(steps.map((s) => [s.label, s.result.verdict]));
  return (
    byLabel.get("swap") === "DENY" &&
    byLabel.get("restore") === "PASS" &&
    byLabel.get("floating") === "REVIEW"
  );
}
